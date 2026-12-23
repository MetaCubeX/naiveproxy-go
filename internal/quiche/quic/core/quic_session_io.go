// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.

// Go bindings for QuicSession. Blocking waits and host transport
// cancellation stay outside the protocol callbacks.
package core

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// sessionIO is owned by the client sequence. UDP workers only publish
// their result and signal. Socket completions can share a pending pump.
// Alarm callbacks run as separate tasks on the same sequence.
type sessionIO struct {
	active       atomic.Bool
	scheduled    atomic.Bool
	woken        atomic.Bool
	cancel       context.CancelFunc
	stopWatching func()
}

func (s *Session) signal() {
	if s.io.active.Load() {
		s.io.woken.Store(true)
		if s.io.scheduled.CompareAndSwap(false, true) {
			s.taskRunner.PostTask(s.pumpIO)
		}
	}
}

// While processing a burst keep the pump scheduled. A worker that wakes
// us in the middle of a packet cannot get ahead of that packet's tasks.
func (s *Session) yieldIO() {
	s.io.scheduled.Store(false)
	if s.io.woken.Load() {
		s.signal()
	}
}

// RequestClose never waits for the next packet pump or for the host to
// close the socket. The close watchdog bounds blocked writes.
func (s *Session) RequestClose(code uint32, reason string) {
	s.closeWithError(NewConnectionError(code, reason), sendConnectionClosePacket)
	if !s.io.active.Load() && s.reader != nil {
		// CreateSessionComplete failed or the attempt was abandoned before
		// CryptoConnect installed its event loop. Close owns teardown here.
		reader := s.reader
		s.reader = nil
		s.migration = nil
		s.releaseTransportState()
		cleanup := func() {
			reader.closeSocket()
			reader.stopReading()
			close(s.done)
		}
		if s.taskRunner != nil {
			s.taskRunner.RunBlocking(cleanup)
		} else {
			go cleanup()
		}
	}
}

// The initial pump cannot run until CryptoConnect has returned, even
// if the first datagram is ready.
func (s *Session) startIO() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	s.io.cancel = cancel
	s.io.scheduled.Store(true)
	s.io.active.Store(true)
	go s.writer.writePackets(s.reader.socket, s.signal)
	if m := s.migration; m != nil {
		m.packetReaders = []*pathValidationContext{{reader: s.reader, writer: s.writer}}
	}
	s.taskRunner.PostTask(s.pumpIO)
	return ctx
}

func (s *Session) cancelCryptoConnect(err error) {
	s.closeWithError(err, silentClose)
}

// Take the pending callback and stop watching its caller's context before
// handing the connection to the attempt or waiting for the socket to close.
func (s *Session) takeConnectCallback() func(error) {
	done := s.callback
	s.callback = nil
	if s.io.stopWatching != nil {
		s.io.stopWatching()
		s.io.stopWatching = nil
	}
	return done
}

// Each reader runs its own synchronous burst in OnReadMultipleComplete. Dispatch
// pending socket callbacks on the shared network sequence.
func (s *Session) pumpIO() {
	if !s.io.active.Load() {
		return
	}
	s.io.woken.Store(false)
	s.dispatchCompletions()
	if !s.connected() {
		s.closeSession()
		return
	}
	s.yieldIO()
}

// Copy the active writer before finalizing the close.
// Finish blocking socket operations off the network sequence.
func (s *Session) closeSession() {
	// Failed attempts must not publish their result while the host can
	// still send the Initial flight or hold the abandoned UDP socket.
	done, err := s.takeConnectCallback(), s.err
	writer := s.writer
	writer.delegate = nil
	s.releaseTransportState()
	s.io.active.Store(false)
	writer.retryTimer.Stop()
	writer.runner = nil
	s.io.cancel()
	s.io.cancel = nil
	reader, watchdog, migration := s.reader, s.closeWatchdog, s.migration
	s.migration = nil
	s.reader, s.closeWatchdog = nil, nil
	s.taskRunner.RunBlocking(func() {
		writer.finishWrite(reader.socket)
		watchdog.Stop()
		migration.close()
		reader.closeSocket()
		writer.onSocketClosed()
		reader.stopReading()
		close(s.done)
		if done != nil {
			s.taskRunner.PostTask(func() { done(err) })
		}
	})
}

// Socket teardown can also run before Initialize installs a visitor.
func (s *Session) releaseTransportState() {
	s.Client, s.application = nil, nil
	s.cryptoStream.Close()
	s.cryptoStream.quicCryptoStream = quicCryptoStream{}
	s.deleteConnection()
	s.destroy()
}

// Dispatch writes first. Leave unread results on the submitting socket
// until its callback runs. A retired path can then drain its own queues.
func (s *Session) dispatchCompletions() {
	if !s.connected() {
		return
	}
	select {
	case result := <-s.writer.completed:
		s.writer.onWriteComplete(result)
	default:
	}
	if m := s.migration; m != nil {
		probe := s.pathValidator.path
		if probe != nil {
			select {
			case result := <-probe.writer.completed:
				probe.writer.onWriteComplete(result)
				// The candidate may have been promoted or discarded.
				s.signal()
				return
			default:
			}
		}
		if reader, incoming := m.readIfReady(probe); reader != nil {
			reader.onReadMultipleComplete(incoming)
			// Other readers may already have signaled this same turn.
			if probe != nil || len(m.packetReaders) > 1 {
				s.signal()
			}
		}
	} else if incoming, ready := s.reader.readIfReady(); ready {
		s.reader.onReadMultipleComplete(incoming)
	}
}

func (s *Session) scheduleClose() {
	// A protocol callback may still be using the framer or a stream.
	// Only destruction and host cleanup need to wait for it to unwind.
	s.GoingAway = true
	if s.application != nil {
		s.application.cancelStreamCallbacks()
	}
	// The active socket may need the pending dial canceled to close.
	// The dialer owns any result not yet handed to the sequence.
	if m := s.migration; m != nil && m.cancelDial != nil {
		m.cancelDial()
	}
	if s.io.active.Load() {
		// Datagram adapters may be layered over a stream that blocks even on
		// writes. Enforce termination for asynchronous protocol failures as
		// well as for an explicit local Close.
		s.closeWatchdog = time.AfterFunc(300*time.Millisecond, s.reader.closeSocket)
	}
	s.signal()
}

func (s *Session) Done() <-chan struct{} { return s.done }

// SocketAddresses lets a detached Go connection observe port migration without
// retaining the session, its transport queues or its encryption state.
type SocketAddresses struct {
	localAddrMu   sync.Mutex
	local, remote net.Addr
}

func (s *SocketAddresses) RemoteAddr() net.Addr { return s.remote }

func (s *SocketAddresses) setLocalAddr(local net.Addr) {
	s.localAddrMu.Lock()
	s.local = local
	s.localAddrMu.Unlock()
}

func (s *SocketAddresses) LocalAddr() net.Addr {
	s.localAddrMu.Lock()
	defer s.localAddrMu.Unlock()
	return s.local
}

func (s *Session) Err() error {
	return s.err
}
