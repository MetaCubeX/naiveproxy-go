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

// Slot changes within one synchronous packet burst are deferred until
// the flusher yields. Socket writers and connection IDs own their timers.
func (conn *quicConnection) alarmDeadlinesForWriter(writeBlocked bool) [alarmSlotCount]time.Time {
	deadlines := conn.alarmDeadlines()
	if writeBlocked {
		// OnCanWrite handles overdue ACKs once the socket unblocks.
		deadlines[sendSlot], deadlines[ackSlot] = time.Time{}, time.Time{}
	}
	return deadlines
}

// An alarm fires on its own selected turn, even when a socket completion
// has already queued the next packet pump.
func (s *Session) onAlarm() {
	s.mu.Lock()
	if s.err == nil {
		if err := s.fireAlarms(time.Now(), s.writer, s.writer.buffer[:]); err != nil {
			s.fail(err, s.silent)
		}
	}
	s.mu.Unlock()
	s.resumeIO()
}

func (s *Session) onRetireConnectionIDAlarm() {
	s.mu.Lock()
	if s.err == nil {
		s.onPeerIssuedConnectionIDRetired()
	}
	s.mu.Unlock()
	s.resumeIO()
}

func (s *Session) onPathValidationRetry() {
	s.mu.Lock()
	if s.err == nil {
		s.migration.validator.onRetryTimeout(time.Now())
	}
	s.mu.Unlock()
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

func (s *Session) closeLocal(e *ConnectionError) error {
	reader := s.requestClose(e)
	if reader != nil {
		_ = reader.socket.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	}
	<-s.done
	return nil
}

func (s *Session) requestClose(e *ConnectionError) *chromiumPacketReader {
	s.mu.Lock()
	s.fail(e, false)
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
		s.mu.Unlock()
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
		return nil
	}
	reader := s.reader
	s.mu.Unlock()
	return reader
}

// RequestClose never waits for this sequence's next packet pump or for
// the host to close the socket. The close watchdog bounds blocked writes.
func (s *Session) RequestClose(code uint32, reason string) {
	s.requestClose(NewConnectionError(code, reason))
}

func (s *Session) CloseWithQuicError(code uint32, reason string) error {
	return s.closeLocal(NewConnectionError(code, reason))
}

func (s *Session) Close() error {
	return s.closeLocal(newConnectionCloseFrame(qNoError, 0, "Connection closed by application", 0))
}

func waitChannel(ch *chan struct{}) chan struct{} {
	if *ch == nil {
		*ch = make(chan struct{})
	}
	return *ch
}

func signalChannel(ch *chan struct{}) {
	if *ch != nil {
		close(*ch)
		*ch = nil
	}
}

// Call while holding mu on the network sequence. The initial pump cannot
// run until CryptoConnect has returned, even if the first datagram is ready.
func (s *Session) startIO(events *sessionIO) {
	events.initial = s.reader
	events.scheduled.Store(true)
	s.events.Store(events)
	s.reader.startReadLoop(s.signal)
	s.writer = newChromiumPacketWriter(s.reader.socket, events.runner, s.signal)
	events.runner.PostTask(s.pumpIO)
}

func (s *Session) cancelCryptoConnect(err error) {
	s.mu.Lock()
	s.fail(err, true)
	s.mu.Unlock()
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
	s.mu.Unlock()
	done(nil)
	s.mu.Lock()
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
	if !completed.readReady && !completed.writeReady && !completed.proofReady && !completed.probeDialReady && !completed.probeWriteReady {
		completed = s.pollCompletions(io.initial, s.writer, s.cryptoStream.proofVerifyCallback)
	}
	for {
		s.mu.Lock()
		completed.cancelErr = io.ctx.Err()
		s.dispatchCompletions(io.ctx, io.initial, &completed)
		now := time.Now()
		if s.migration != nil {
			s.finishMigrationEvents(now)
		}
		if s.err == nil {
			s.resumePacketWrites(now, !completed.writeReady || completed.proofReady)
		}
		if s.err != nil {
			s.events.Store(nil)
			s.closeSessionAndUnlock(now, io)
			return
		}
		writer := s.writer
		s.alarms.rescheduleUnderlyingAlarms(time.Now(), s.alarmDeadlinesForWriter(writer.isWriteBlocked()))
		continuing := s.flusher.continuing || !s.bufferedPackets.Empty()
		proof := s.cryptoStream.proofVerifyCallback
		s.mu.Unlock()

		completed = s.pollCompletions(io.initial, writer, proof)
		if completed.readReady {
			reader := completed.packetReader
			if reader == nil {
				reader = io.initial
			}
			if reader.numPacketsRead != 0 {
				continue
			}
		}
		if completed.readReady || completed.writeReady || completed.proofReady || completed.probeDialReady || completed.probeWriteReady {
			io.pending = completed
			s.signal()
		} else if continuing && !writer.isWriteBlocked() {
			s.signal()
		}
		s.yieldIO(io)
		return
	}
}

func (s *Session) resumePacketWrites(now time.Time, writable bool) {
	writer := s.writer
	if writer.retryTimer.IsRunning() {
		s.pauseStreamWrites()
	} else if writable {
		if err := s.writeIfNotBlocked(writer, writer.buffer[:], now); err != nil {
			s.fail(err, s.silent)
		}
	}
}

// Copy the active writer before CloseConnection clears connection state.
// Finish all blocking socket operations after releasing the transport lock.
func (s *Session) closeSessionAndUnlock(now time.Time, io *sessionIO) {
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
	s.mu.Unlock()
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

// A write completion can arrive alongside a read or certificate result.
// The protocol loop dispatches callbacks under the session lock.
type sessionCompletions struct {
	incoming                          datagramRead
	written                           datagramWrite
	packetReader                      *chromiumPacketReader
	probeDialed                       net.Conn
	probeWritten                      datagramWrite
	probeDialReady, probeWriteReady   bool
	proofResult, cancelErr            error
	readReady, writeReady, proofReady bool
}

func (s *Session) dispatchCompletions(ctx context.Context, reader *chromiumPacketReader, completed *sessionCompletions) {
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
	if completed.proofReady && s.err == nil && ctx.Err() == nil {
		s.fail(s.cryptoStream.runProofVerifierCallback(completed.proofResult), false)
	}
	if completed.probeDialReady {
		s.finishStartProbing(completed.probeDialed, time.Now())
	}
	if completed.probeWriteReady {
		s.migration.validator.onProbeWriteComplete(completed.probeWritten)
	}
	if completed.readReady {
		reader.onReadComplete(s, completed.incoming, time.Now())
	}
}

func (s *Session) pollCompletions(reader *chromiumPacketReader, writer *chromiumPacketWriter, proofCompleted <-chan error) (completed sessionCompletions) {
	// A completion already available on this turn can resume a
	// ConsumeData call immediately. Otherwise keep dispatching reads,
	// alarms and cancellation while the socket owns the packet.
	select {
	case completed.written = <-writer.completed:
		completed.writeReady = true
	default:
	}
	// Do not starve the TLS callback if the socket is continuously readable.
	if proofCompleted != nil {
		select {
		case completed.proofResult = <-proofCompleted:
			completed.proofReady = true
			return completed
		default:
		}
	}
	var probeDial <-chan net.Conn
	var probeWrite <-chan datagramWrite
	now := time.Now()
	if m := s.migration; m != nil {
		probeDial = m.dialReady
		if path := m.validator.path; path != nil {
			probeWrite = path.writer.completed
		}
		select {
		case completed.probeDialed = <-probeDial:
			completed.probeDialReady = true
			return completed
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
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.local
}

func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *Session) EarlyApplicationState() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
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

// ClientApplication receives the QuicSpdySession callbacks. These may
// reenter the transport, so release the session lock before calling them.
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
	// An application already sending early data may hold its own lock
	// while calling into the transport. Only the packet loop drives TLS.
	app := s.application
	s.mu.Unlock()
	detail := app.OnAlpsData(data)
	s.mu.Lock()
	if s.err != nil {
		return s.err
	}
	if detail != "" {
		return newConnectionCloseFrame(qHandshakeFailed, 0, "Error processing ALPS data: "+detail, 0)
	}
	return nil
}

func (s *Session) EarlyDataAccepted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cryptoStream.earlyAccepted
}

func (s *Session) SetApplicationState(data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		s.cryptoStream.SetServerApplicationStateForResumption(data)
	}
}
