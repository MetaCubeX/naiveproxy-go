// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.

// Go bindings for QuicSession. Blocking waits and host transport
// cancellation stay outside the protocol callbacks.
package core

import (
	"bytes"
	"context"
	"net"
	"sync/atomic"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
)

// sessionIO is owned by the client sequence. UDP workers only publish
// their result and signal. Socket completions can share a pending pump.
// Alarm callbacks run as separate tasks on the same sequence.
type sessionIO struct {
	runner       *base.SingleThreadTaskRunner
	scheduled    atomic.Bool
	woken        atomic.Bool
	ctx          context.Context
	initial      *chromiumPacketReader
	pending      sessionCompletions
	onConnect    func(error)
	stopWatching func()
}

func (s *Session) signal() {
	if events := s.events.Load(); events != nil {
		events.woken.Store(true)
		if events.scheduled.CompareAndSwap(false, true) {
			events.runner.PostTask(s.pumpIO)
		}
	}
}

// While processing a burst keep the pump scheduled. A worker that wakes
// us in the middle of a packet cannot get ahead of that packet's tasks.
func (s *Session) yieldIO(io *sessionIO) {
	io.scheduled.Store(false)
	if io.woken.Load() {
		s.signal()
	}
}

// An alarm fires on its own selected turn, even when a socket completion
// has already queued the next packet pump.
func (s *Session) onAlarm() {
	if s.err == nil {
		if err := s.alarms.fireAlarms(time.Now()); err != nil {
			s.fail(err, s.silent)
		}
	}
	s.resumeIO()
}

func (s *Session) onRetireConnectionIDAlarm() {
	if s.err == nil {
		s.onPeerIssuedConnectionIDRetired()
	}
	s.resumeIO()
}

func (s *Session) onPathValidationRetry() {
	if s.err == nil {
		s.migration.validator.onRetryTimeout(time.Now())
	}
	s.resumeIO()
}

func (s *Session) resumeIO() {
	if io := s.events.Load(); io != nil && io.scheduled.CompareAndSwap(false, true) {
		s.pumpIO()
	}
}

// SetOnClosed installs the protocol callback before starting I/O. It
// runs at connection teardown, before the current packet task yields.
// Done is separate and joins the host socket after the final write.
func (s *Session) SetOnClosed(callback func()) {
	s.onClosed = callback
}

// RequestClose never waits for the next packet pump or for the host to
// close the socket. The close watchdog bounds blocked writes.
func (s *Session) RequestClose(code uint32, reason string) {
	s.fail(NewConnectionError(code, reason), false)
	if s.cancel == nil && s.reader != nil {
		// CreateSessionComplete failed or the attempt was abandoned before
		// CryptoConnect installed its event loop. Close owns teardown here.
		reader := s.reader
		s.reader = nil
		s.migration = nil
		// A constructor can relinquish the socket before Initialize binds a visitor.
		if s.visitor != nil {
			s.tearDownLocalConnectionState()
		} else {
			_ = s.cryptoStream.Close()
		}
		cleanup := func() {
			reader.closeSocket()
			reader.stopReading()
			close(s.done)
		}
		if s.onClosed != nil {
			s.pool.Runner.PostTask(s.onClosed)
			s.pool.Runner.RunBlocking(cleanup)
		} else {
			go cleanup()
		}
	}
}

// The initial pump cannot run until CryptoConnect has returned, even
// if the first datagram is ready.
func (s *Session) startIO(events *sessionIO) {
	events.initial = s.reader
	events.scheduled.Store(true)
	s.events.Store(events)
	s.reader.startReadLoop(s.signal)
	s.writer = newChromiumPacketWriter(s.reader.socket, events.runner, s.signal)
	events.runner.PostTask(s.pumpIO)
}

func (s *Session) cancelCryptoConnect(err error) {
	s.fail(err, true)
}

// The attempt can immediately activate the session and allocate streams.
func (s *Session) runConnectCallback() {
	io := s.events.Load()
	if io == nil || io.onConnect == nil {
		return
	}
	done := io.onConnect
	io.onConnect = nil
	io.stopWatching()
	io.stopWatching = nil
	done(nil)
}

// Run a synchronous read burst on the current stack. The next pending
// operation, packet/time budget or blocked writer returns control to the
// same task queue used by the other sessions and the tunnel callbacks.
func (s *Session) pumpIO() {
	io := s.events.Load()
	if io == nil {
		return
	}
	io.woken.Store(false)
	completed := io.pending
	io.pending = sessionCompletions{}
	if !completed.readReady && !completed.writeReady && !completed.probeWriteReady {
		completed = s.pollCompletions(io.initial, s.writer)
	}
	for {
		completed.cancelErr = io.ctx.Err()
		s.dispatchCompletions(io.initial, &completed)
		now := time.Now()
		if s.migration != nil {
			s.finishMigrationEvents(now)
		}
		if s.err == nil {
			s.resumePacketWrites(now, completed.writeReady)
		}
		if s.err != nil {
			s.events.Store(nil)
			s.closeSession(now, io)
			return
		}
		writer := s.writer
		s.alarms.rescheduleUnderlyingAlarms(time.Now(), writer.isWriteBlocked())
		continuing := s.flusher.continuing || !s.bufferedPackets.Empty()

		completed = s.pollCompletions(io.initial, writer)
		if completed.readReady {
			reader := completed.packetReader
			if reader == nil {
				reader = io.initial
			}
			if reader.numPacketsRead != 0 {
				continue
			}
		}
		if completed.readReady || completed.writeReady || completed.probeWriteReady {
			io.pending = completed
			s.signal()
		} else if continuing && !writer.isWriteBlocked() {
			s.signal()
		}
		s.yieldIO(io)
		return
	}
}

func (s *Session) resumePacketWrites(now time.Time, writeDispatched bool) {
	// OnWriteUnblocked already resumed the connection on a successful write.
	if s.writer.retryTimer.IsRunning() {
		s.pauseStreamWrites()
	} else if !writeDispatched {
		if err := s.writeIfNotBlocked(now); err != nil {
			s.fail(err, s.silent)
		}
	}
}

// Copy the active writer before CloseConnection clears connection state.
// Finish blocking socket operations off the network sequence.
func (s *Session) closeSession(now time.Time, io *sessionIO) {
	// Failed attempts must not publish their result while the host can
	// still send the Initial flight or hold the abandoned UDP socket.
	done, err := io.onConnect, s.err
	if done != nil {
		io.stopWatching()
	}
	writer := s.writer
	closing := s.closeConnection(writer.buffer[:], now)
	writer.retryTimer.Stop()
	writer.runner = nil
	if s.migration != nil && s.migration.validator.path != nil {
		s.migration.validator.retryTimer.cancel()
		s.migration.validator.path.writer.retryTimer.Stop()
	}
	s.cancel()
	reader, watchdog, migration := s.reader, s.closeWatchdog, s.migration
	s.migration = nil
	s.reader, s.closeWatchdog, s.cancel = nil, nil, nil
	if s.onClosed != nil {
		s.onClosed()
	}
	io.runner.RunBlocking(func() {
		writer.writeClosingPackets(reader.socket, closing)
		watchdog.Stop()
		migration.close()
		reader.closeSocket()
		writer.onSocketClosed()
		reader.stopReading()
		close(s.done)
		if done != nil {
			io.runner.PostTask(func() { done(err) })
		}
	})
}

// A write completion can arrive alongside a read or a path probe.
type sessionCompletions struct {
	incoming     datagramRead
	written      datagramWrite
	packetReader *chromiumPacketReader

	probeWritten          datagramWrite
	probeWriteReady       bool
	cancelErr             error
	readReady, writeReady bool
}

func (s *Session) dispatchCompletions(reader *chromiumPacketReader, completed *sessionCompletions) {
	if completed.packetReader != nil {
		reader = completed.packetReader
	}
	// ClosedStreamsCleanUpDelegate runs on a later event loop turn.
	// Keep streams alive until the synchronous read burst has ended.
	if len(s.closedStreams) != 0 && (!completed.readReady || reader.numPacketsRead == 0) {
		s.cleanUpClosedStreams()
	}
	if completed.cancelErr != nil {
		s.fail(completed.cancelErr, true)
	}
	if completed.writeReady {
		s.writer.dispatchWriteComplete(s, completed.written)
	}
	if completed.probeWriteReady {
		s.migration.validator.onProbeWriteComplete(completed.probeWritten)
	}
	if completed.readReady {
		reader.onReadComplete(s, completed.incoming, time.Now())
	}
}

func (s *Session) pollCompletions(reader *chromiumPacketReader, writer *chromiumPacketWriter) (completed sessionCompletions) {
	// A completion already available on this turn can resume a
	// ConsumeData call immediately. Otherwise keep dispatching reads,
	// alarms and cancellation while the socket owns the packet.
	select {
	case completed.written = <-writer.completed:
		completed.writeReady = true
	default:
	}
	var probeWrite <-chan datagramWrite
	now := time.Now()
	if m := s.migration; m != nil {
		if path := m.validator.path; path != nil {
			probeWrite = path.writer.completed
		}
		select {
		case completed.probeWritten = <-probeWrite:
			completed.probeWriteReady = true
			return completed
		default:
		}
		completed.packetReader, completed.incoming, completed.readReady = m.readIfReady(now, reader)
	} else {
		completed.incoming, completed.readReady = reader.readIfReady(now)
	}
	return completed
}

func (s *Session) fail(err error, silent bool) {
	if err == nil || s.err != nil {
		return
	}
	s.err = err
	s.silent = silent
	// The active socket may need the pending dial canceled to close.
	// The dialer owns any result not yet handed to the sequence.
	if m := s.migration; m != nil && m.cancelDial != nil {
		m.cancelDial()
	}
	if s.cancel != nil {
		// Datagram adapters may be layered over a stream that blocks even on
		// writes. Enforce termination for asynchronous protocol failures as
		// well as for an explicit local Close.
		s.closeWatchdog = time.AfterFunc(300*time.Millisecond, s.reader.closeSocket)
	}
	s.signal()
}

func (s *Session) Done() <-chan struct{} { return s.done }
func (s *Session) RemoteAddr() net.Addr  { return s.remote }

func (s *Session) LocalAddr() net.Addr {
	s.localAddrMu.Lock()
	defer s.localAddrMu.Unlock()
	return s.local
}

func (s *Session) Err() error {
	return s.err
}

func (s *Session) EarlyApplicationState() []byte {
	return bytes.Clone(s.cryptoStream.earlyState)
}

// OpenStaticStream runs during QuicSpdySession::Initialize, before
// CryptoConnect starts the packet loop. The caller owns the session
// until all three streams have been activated.
func (s *Session) OpenStaticStream(streamType uint64) *Stream {
	if !s.canOpenNextOutgoingUnidirectionalStream() {
		return nil
	}
	stream := newStream(s.getNextOutgoingUnidirectionalStreamID(), s, true)
	stream.staticType = streamType
	s.activateStream(stream)
	return stream
}

// ClientApplication receives the QuicSpdySession callbacks. Each can
// synchronously reenter the transport on the same network sequence.
type ClientApplication interface {
	ResumeApplicationState(state []byte) bool
	OnAlpsData(data []byte) string
	OnZeroRTTRejected()
	OnDatagramReceived(datagram []byte) error
	OnStreamReset(stream *Stream)
	ProcessReadUnidirectionalPendingStream(streamType uint64, pending *Stream) (onDataAvailable func() error, err error)
	MaybeBundleOpportunistically()
	SendInitialData() error
}

func (s *Session) onAlpsData(data []byte) error {
	if s.application == nil {
		return nil
	}
	detail := s.application.OnAlpsData(data)
	if s.err != nil {
		return s.err
	}
	if detail != "" {
		return newConnectionCloseFrame(qHandshakeFailed, 0, "Error processing ALPS data: "+detail, 0)
	}
	return nil
}

func (s *Session) EarlyDataAccepted() bool {
	return s.cryptoStream.earlyAccepted
}

func (s *Session) SetApplicationState(data []byte) {
	if s.err == nil {
		s.cryptoStream.SetServerApplicationStateForResumption(data)
	}
}
