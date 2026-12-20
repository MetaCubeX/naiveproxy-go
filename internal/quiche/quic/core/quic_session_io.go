// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.

// Go bindings for QuicSession. Blocking waits and host transport
// cancellation stay outside the protocol callbacks.
package core

import (
	"bytes"
	"context"
	"errors"
	"net"
	"time"
)

func (s *Session) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Session) closeLocal(e *ConnectionError) error {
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
		reader.closeSocket()
		reader.stopReading()
		close(s.done)
		return nil
	}
	reader := s.reader
	s.mu.Unlock()
	// Interrupt a blocked write without retaining a user goroutine.
	if reader != nil {
		_ = reader.socket.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	}
	<-s.done
	return nil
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

// WaitForStream joins a pending TryCreateStream after the caller has
// released its application lock. Under the transport lock a completed
// callback wins over simultaneous Go context cancellation.
func (s *Session) WaitForStream(ctx context.Context, request *StreamRequest) (*Stream, error) {
	select {
	case <-request.done:
		return request.stream, request.err
	case <-ctx.Done():
		s.mu.Lock()
		defer s.mu.Unlock()
		if request.stream != nil || request.err != nil {
			return request.stream, request.err
		}
		s.cancelRequest(request)
		return nil, ctx.Err()
	}
}

// Wait for QuicChromiumClientSession::CryptoConnect's completion callback.
// The session loop owns the transport even if the caller stops waiting.
func (s *Session) startCryptoConnect(ctx context.Context, ready <-chan struct{}) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	if s.err != nil {
		err := s.err
		s.mu.Unlock()
		return err
	}
	if s.cancel != nil {
		s.mu.Unlock()
		return errors.New("quic: handshake already started")
	}
	runCtx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.mu.Unlock()
	go s.run(runCtx)
	select {
	case <-ready:
		if ctx.Err() == nil {
			return s.Err()
		}
	case <-s.done:
		return s.Err()
	case <-ctx.Done():
	}
	// QuicSessionAttempt::Cancel requests a silent close. The packet
	// reader owns the socket until OnConnectionClosed.
	err := ctx.Err()
	s.mu.Lock()
	s.fail(err, true)
	s.mu.Unlock()
	cancel()
	return err
}

func (s *Session) run(ctx context.Context) {
	s.mu.Lock()
	s.reader.startReadLoop(nil)
	// The initial reader always owns the completion channel selected by
	// waitForCompletions. Readers added during migration wake the loop.
	initial := s.reader
	s.writer = newChromiumPacketWriter(initial.socket)
	if s.err == nil {
		s.fail(s.cryptoStream.cryptoConnect(ctx), false)
	}
	s.mu.Unlock()

	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	var alarms alarmMultiplexer
	var completed sessionCompletions
	for {
		s.mu.Lock()
		s.dispatchCompletions(ctx, initial, &completed)
		now := time.Now()
		if s.migration != nil {
			s.finishMigrationEvents(now)
		}
		if s.err == nil {
			if err := s.firePendingAlarms(now, &alarms); err != nil {
				s.fail(err, s.silent)
			}
		}
		if s.err == nil {
			// A successful write already resumed its delegate. A proof
			// callback on this turn can have produced more CRYPTO data.
			s.resumePacketWrites(now, !completed.writeReady || completed.proofReady)
		}
		if s.err != nil {
			s.closeSessionAndUnlock(now)
			return
		}
		writer := s.writer
		deadline := s.nextAlarmForWriter(&alarms, time.Now(), writer.isWriteBlocked(), writer.retryAt)
		deadline = s.migration.nextDeadline(deadline)
		continuing := s.flusher.continuing || !s.bufferedPackets.Empty()
		proofCompleted := s.cryptoStream.proofVerifyCallback
		s.mu.Unlock()

		completed = s.waitForCompletions(ctx, timer, deadline, continuing, initial, writer, proofCompleted)
	}
}

func (s *Session) resumePacketWrites(now time.Time, writable bool) {
	writer := s.writer
	if !writer.retryAt.IsZero() {
		s.pauseStreamWrites()
		if expired(writer.retryAt, now) {
			writer.retryPacketAfterNoBuffers()
		}
	} else if writable {
		if err := s.writeIfNotBlocked(writer, writer.buffer[:], now); err != nil {
			s.fail(err, s.silent)
		}
	}
}

// Copy the active writer before CloseConnection clears connection state.
// Finish all blocking socket operations after releasing the transport lock.
func (s *Session) closeSessionAndUnlock(now time.Time) {
	writer := s.writer
	closing := s.closeConnection(writer.buffer[:], now)
	s.cancel()
	reader, watchdog, migration := s.reader, s.closeWatchdog, s.migration
	s.migration = nil
	s.reader, s.closeWatchdog, s.cancel = nil, nil, nil
	s.mu.Unlock()
	writer.writeClosingPackets(reader.socket, closing)
	watchdog.Stop()
	migration.close()
	reader.closeSocket()
	writer.onSocketClosed()
	reader.stopReading()
	close(s.done)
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

func (s *Session) waitForCompletions(ctx context.Context, timer *time.Timer, deadline time.Time, continuing bool,
	reader *chromiumPacketReader, writer *chromiumPacketWriter, proofCompleted <-chan error) (completed sessionCompletions) {
	// A completion already available on this turn can resume a
	// ConsumeData call immediately. Otherwise keep dispatching reads,
	// alarms and cancellation while the socket owns the packet.
	select {
	case completed.written = <-writer.completed:
		completed.writeReady = true
		if continuing {
			return completed
		}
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
		if completed.readReady {
			reader = completed.packetReader
		}
	} else {
		completed.incoming, completed.readReady = reader.readIfReady(now)
	}
	// StartReading dispatches synchronous reads on the same stack. A
	// pending read or a yield (numPacketsRead reset) returns control to
	// Chromium's task runner before the next packet can be processed.
	if s.application != nil && (!completed.readReady || reader.numPacketsRead == 0) {
		s.application.RunPostedTasks()
	}
	if completed.readReady || completed.writeReady {
		return completed
	}
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	var wakeup <-chan time.Time
	if !deadline.IsZero() {
		timer.Reset(time.Until(deadline))
		wakeup = timer.C
	}
	select {
	case completed.written = <-writer.completed:
		completed.writeReady = true
	case completed.proofResult = <-proofCompleted:
		completed.proofReady = true
	case completed.probeDialed = <-probeDial:
		completed.probeDialReady = true
	case completed.probeWritten = <-probeWrite:
		completed.probeWriteReady = true
	case completed.incoming = <-reader.completed:
		completed.readReady = true
	case <-s.wake:
	case <-wakeup:
	case <-ctx.Done():
		completed.cancelErr = ctx.Err()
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
	// The dialer owns any late result until the unbuffered handoff.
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

func (s *Session) Done() <-chan struct{}              { return s.done }
func (s *Session) HandshakeComplete() <-chan struct{} { return s.complete }
func (s *Session) RemoteAddr() net.Addr               { return s.remote }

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
	RunPostedTasks()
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
