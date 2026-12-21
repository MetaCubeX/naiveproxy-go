// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.

// Go bindings for QuicSession. Blocking waits and host transport
// cancellation stay outside the protocol callbacks.
package core

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

// sessionIO is owned by the client sequence. UDP workers only publish
// their result and signal. Socket completions can share a pending pump.
// Alarm callbacks run as separate tasks on the same sequence.
type sessionIO struct {
	runner       *base.SingleThreadTaskRunner
	scheduled    atomic.Bool
	woken        atomic.Bool
	ctx          context.Context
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
	s.alarms.fireAlarms(time.Now())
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
		s.pathValidator.onRetryTimeout(time.Now())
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
	s.closeWithError(NewConnectionError(code, reason), sendConnectionClosePacket)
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
			s.cryptoStream.Close()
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
func (s *Session) startIO(runner *base.SingleThreadTaskRunner) *sessionIO {
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	events := &sessionIO{ctx: ctx, runner: runner}
	events.scheduled.Store(true)
	s.events.Store(events)
	s.reader.startReadLoop(s.signal)
	s.writer = newChromiumPacketWriter(s.reader.socket, events.runner, s.signal)
	s.writer.delegate = s
	if m := s.migration; m != nil {
		m.packetReaders = []*pathValidationContext{{reader: s.reader, writer: s.writer}}
	}
	s.alarms.maybeRescheduleUnderlyingAlarms()
	events.runner.PostTask(s.pumpIO)
	return events
}

func (s *Session) cancelCryptoConnect(err error) {
	s.closeWithError(err, silentClose)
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
	if !completed.ready() {
		completed = s.pollCompletions()
	}
	for {
		completed.cancelErr = io.ctx.Err()
		s.dispatchCompletions(&completed)
		now := time.Now()
		if s.err == nil {
			s.resumePacketWrites(now, completed.packetWriter == s.writer)
		}
		if s.err != nil {
			s.closeSession(now, io)
			return
		}
		completed = s.pollCompletions()
		if reader := completed.packetReader; reader != nil && reader.numPacketsRead != 0 {
			continue
		}
		if completed.ready() {
			io.pending = completed
			s.signal()
		} else if !s.bufferedPackets.Empty() && !s.writer.isWriteBlocked() {
			s.signal()
		}
		s.yieldIO(io)
		return
	}
}

func (s *Session) resumePacketWrites(now time.Time, writeDispatched bool) {
	// OnWriteUnblocked already resumed the connection on a successful write.
	if !s.writer.retryTimer.IsRunning() && !writeDispatched {
		s.writeIfNotBlocked(now)
	}
}

// Copy the active writer before finalizing the close.
// Finish blocking socket operations off the network sequence.
func (s *Session) closeSession(now time.Time, io *sessionIO) {
	// Failed attempts must not publish their result while the host can
	// still send the Initial flight or hold the abandoned UDP socket.
	done, err := io.onConnect, s.err
	if done != nil {
		io.stopWatching()
	}
	writer := s.writer
	// The posted WriteToNewSocket can be invalidated by another frame
	// from the same packet. Only an actual pending write owns the buffer.
	writer.delegate = nil
	writer.forceWriteBlocked = false
	// Keep the sequence attached through CancelPathValidation. The
	// validator hands its reader and writer to a blocking cleanup task.
	closing := s.finishClose(writer.buffer[:], now)
	s.events.Store(nil)
	writer.retryTimer.Stop()
	writer.runner = nil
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

// Go stream handles can outlive the connection. Release the queues and
// borrowed buffers normally freed by the C++ session and connection
// destructors once all close notifications have run on the sequence.
func (s *Session) releaseTransportState() {
	s.closedStreamsCleanUpAlarm.permanentCancel()
	s.cleanUpClosedStreams()
	s.closedStreams = nil
	for _, st := range s.streamMap {
		st.frameHandler().destroy()
	}
	for it := s.pendingStreamMap.Begin(); it != nil; it = it.Next() {
		it.Value().releaseTransportState()
	}
	s.pendingStreamMap.Clear()
	s.application = nil
	s.streamMap, s.locallyClosedStreamsHighestOffset = nil, nil
	s.numDrainingStreams, s.numOutgoingDrainingStreams = 0, 0
	s.numZombieStreams, s.numStaticStreams = 0, 0
	s.streamsWithPendingRetransmission.Clear()
	s.ietfStreamIDManager = uberQuicStreamIDManager{}
	s.writeBlockedStreams = writeBlockedList{}
	s.controlFrameManager = controlFrameManager{}
	s.cryptoStream.quicCryptoStream = quicCryptoStream{}
	s.cryptoStream.Close()

	conn := &s.quicConnection
	conn.writer = nil
	conn.undecryptablePackets = nil
	conn.bufferedPackets = common.QuicheCircularDeque[[]byte]{}
	conn.receivedCoalescedPackets = common.QuicheCircularDeque[[]byte]{}
	conn.serverSupportedVersions = nil
	conn.sentPacketManager.unackedPackets = unackedPacketMap{}
	conn.sentPacketManager.lastAckFrame = ackFrame{}
	conn.sentPacketManager.packetsAcked, conn.sentPacketManager.packetsLost = nil, nil
	conn.uberReceivedPacketManager = uberReceivedPacketManager{}
	*conn.framer = quicFramer{}
	conn.packetCreator.clearPacket()
	conn.packetCreator.retryToken = nil
	conn.coalescedPacket.clear()
	conn.defaultPath.statelessResetToken = nil
	conn.alternativePath = pathState{}
	// A pending scope may still be released by the application after close.
	conn.flusher = packetFlusher{}
}

// A completion may wait in the queue while a path is retired. Bind each
// result to the socket or probe that submitted the operation.
type sessionCompletions struct {
	packetReader *chromiumPacketReader
	incoming     datagramRead
	packetWriter *chromiumPacketWriter
	written      datagramWrite
	probe        *pathValidationContext
	probeWritten datagramWrite
	cancelErr    error
}

func (c *sessionCompletions) ready() bool {
	return c.packetReader != nil || c.packetWriter != nil || c.probe != nil
}

func (s *Session) dispatchCompletions(completed *sessionCompletions) {
	if completed.cancelErr != nil {
		s.closeWithError(completed.cancelErr, silentClose)
	}
	if completed.packetWriter != nil && completed.packetWriter == s.writer {
		s.writer.onWriteComplete(completed.written)
	}
	if completed.probe != nil && completed.probe == s.pathValidator.path {
		completed.probe.writer.onWriteComplete(completed.probeWritten)
	}
	if reader := completed.packetReader; reader != nil {
		reader.onReadComplete(s, completed.incoming, time.Now())
	}
}

func (s *Session) pollCompletions() (completed sessionCompletions) {
	writer := s.writer
	// A completion already available on this turn can resume a
	// ConsumeData call immediately. Otherwise keep dispatching reads,
	// alarms and cancellation while the socket owns the packet.
	select {
	case completed.written = <-writer.completed:
		completed.packetWriter = writer
	default:
	}
	now := time.Now()
	if m := s.migration; m != nil {
		probe := s.pathValidator.path
		if probe != nil {
			select {
			case completed.probeWritten = <-probe.writer.completed:
				completed.probe = probe
				return completed
			default:
			}
		}
		completed.packetReader, completed.incoming = m.readIfReady(now, probe)
	} else if incoming, ready := s.reader.readIfReady(now); ready {
		completed.packetReader, completed.incoming = s.reader, incoming
	}
	return completed
}

func (s *Session) scheduleClose() {
	if s.application != nil {
		s.application.cancelStreamCallbacks()
	}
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

func (s *Session) EarlyApplicationState() []byte {
	return bytes.Clone(s.cryptoStream.earlyState)
}

// ClientApplication is the virtual dispatch from QuicSession to
// QuicSpdySession on the owning network sequence.
type ClientApplication interface {
	ResumeApplicationState(state []byte) bool
	OnAlpsData(data []byte) string
	OnDatagramReceived(datagram []byte)
	processReadUnidirectionalPendingStream(pending *pendingStream) *Stream
	MaybeBundleOpportunistically()
	SendInitialData()
	cancelStreamCallbacks()
}

func (s *Session) EarlyDataAccepted() bool {
	return s.cryptoStream.earlyAccepted
}
