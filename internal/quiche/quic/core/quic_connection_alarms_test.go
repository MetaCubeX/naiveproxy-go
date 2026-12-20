package core

import (
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

// A stopped pump lets tests fire individual alarms at exact deadlines.
func testAlarmFactory() quicChromiumAlarmFactory {
	return quicChromiumAlarmFactory{taskRunner: base.NewSingleThreadTaskExecutor().TaskRunner()}
}

func (conn *quicConnection) nextAlarm(retryAt time.Time) time.Time {
	alarms := newAlarmMultiplexer(testAlarmFactory(), func() {})
	alarms.rescheduleUnderlyingAlarms(conn.start, conn.alarmDeadlinesForWriter(!retryAt.IsZero()))
	at := earlier(alarms.nowAlarm.deadline, alarms.laterAlarm.deadline)
	at = earlier(at, conn.peerIssuedCIDManager.retireConnectionIDAlarm.deadline)
	return earlier(at, retryAt)
}

func TestAlarmMultiplexerReschedule(t *testing.T) {
	now := time.Unix(1, 0)
	for _, shift := range []time.Duration{-time.Millisecond, -999 * time.Microsecond, 999 * time.Microsecond, time.Millisecond} {
		var conn quicConnection
		fires := 0
		m := newAlarmMultiplexer(testAlarmFactory(), func() { fires++ })
		first := now.Add(5 * time.Millisecond)
		conn.sendAlarm = first
		m.rescheduleUnderlyingAlarms(now, conn.alarmDeadlines())
		if m.laterAlarm.deadline != first || !m.laterAlarm.timer.IsRunning() {
			t.Fatal(m.laterAlarm.deadline)
		}
		// The future alarm keeps its deadline across a slot change.
		conn.sendAlarm = time.Time{}
		conn.ackAlarm = first.Add(shift)
		want := conn.ackAlarm
		if shift.Abs() < time.Millisecond {
			want = first
		}
		m.rescheduleUnderlyingAlarms(now, conn.alarmDeadlines())
		if m.laterAlarm.deadline != want {
			t.Fatalf("shift %v: got %v, want %v", shift, m.laterAlarm.deadline, want)
		}
		conn.sendAlarm = now
		m.rescheduleUnderlyingAlarms(now, conn.alarmDeadlines())
		if m.nowAlarm.deadline != now || m.laterAlarm.deadline != want || !m.nowAlarm.timer.IsRunning() || !m.laterAlarm.timer.IsRunning() {
			t.Fatal("immediate slot displaced the future alarm")
		}
		m.nowAlarm.fire()
		m.nowAlarm.fire()
		if fires != 1 || m.nowAlarm.isSet() || m.laterAlarm.deadline != want {
			t.Fatal("immediate alarm did not fire once")
		}
		conn.sendAlarm = time.Time{}
		m.laterAlarm.fire()
		if fires != 2 || m.laterAlarm.isSet() {
			t.Fatal("future alarm did not fire")
		}
		if err := conn.fireAlarms(want, nil, nil); err != nil {
			t.Fatal(err)
		}
		m.rescheduleUnderlyingAlarms(want, conn.alarmDeadlines())
		if want.Before(first.Add(shift)) {
			if m.laterAlarm.deadline != first.Add(shift) {
				t.Fatal("early platform wake did not arm remaining delay", m.laterAlarm.deadline)
			}
		} else if m.laterAlarm.isSet() || m.nowAlarm.isSet() {
			t.Fatal("consumed ACK remained scheduled")
		}
	}
}

func TestAlarmMultiplexerIndependentDeadlines(t *testing.T) {
	s := activeTestSession(t)
	s.replaceInitialServerConnectionID("old")
	now := s.start
	s.sendAlarm, s.ackAlarm = now, now
	s.retransmissionAlarm = now.Add(3 * time.Millisecond)
	retire := &s.peerIssuedCIDManager.retireConnectionIDAlarm
	retire.set(now.Add(time.Millisecond))
	s.alarms.rescheduleUnderlyingAlarms(now, s.alarmDeadlinesForWriter(true))
	if s.alarms.nowAlarm.isSet() || s.alarms.laterAlarm.deadline != s.retransmissionAlarm ||
		!retire.timer.IsRunning() || retire.deadline != now.Add(time.Millisecond) {
		t.Fatal("connection ID retirement and transport alarms must be independent")
	}
	s.alarms.cancelAllAlarms()
	s.alarms.rescheduleUnderlyingAlarms(now, s.alarmDeadlines())
	if !retire.isSet() || s.alarms.laterAlarm.isSet() || s.alarms.nowAlarm.isSet() ||
		!s.alarms.nowAlarm.isPermanentlyCancelled() || !s.alarms.laterAlarm.isPermanentlyCancelled() {
		t.Fatal("canceling connection alarms affected a standalone alarm")
	}
	retire.cancel()
}

func TestQuicChromeAlarmRearm(t *testing.T) {
	runner := testutil.NewTaskRunner()
	defer runner.Close()
	woke := make(chan struct{}, 1)
	factory := quicChromiumAlarmFactory{taskRunner: runner}
	alarm := factory.createAlarm(func() { woke <- struct{}{} })
	runner.Call(func() {
		alarm.set(time.Now().Add(time.Hour))
		alarm.onAlarm()
		if !alarm.timer.IsRunning() || len(woke) != 0 {
			t.Error("early wake-up fired the delegate")
		}
		alarm.cancel()
		if alarm.isSet() || alarm.timer.IsRunning() {
			t.Error("a canceled timer must not wake the event loop")
		}
		alarm.set(time.Now())
	})
	select {
	case <-woke:
	case <-time.After(time.Second):
		t.Fatal("alarm did not rearm")
	}
}

func TestNetworkAlarmDeadlines(t *testing.T) {
	s := activeTestSession(t)
	s.cryptoStream.state = handshakeStart
	s.sent.handshakeFinished = false
	s.config().maxTimeBeforeCryptoHandshake = 6 * time.Second
	s.config().maxIdleTimeBeforeCryptoHandshake = 3 * time.Second
	s.setNetworkTimeouts(s.config().maxTimeBeforeCryptoHandshake, s.config().maxIdleTimeBeforeCryptoHandshake)
	s.maxUndecryptablePackets = 0
	if s.shouldEnqueueUndecryptablePacket(handshake, false) {
		t.Fatal("queued with zero configured allowance")
	}
	if got := s.idleNetworkDetector.alarm; got != s.start.Add(2*time.Second) {
		t.Fatal("idle deadline", got)
	}
	s.idleNetworkDetector.onPacketReceived(s.start.Add(3 * time.Second))
	s.idleNetworkDetector.onPacketSent(s.start.Add(4 * time.Second))
	s.idleNetworkDetector.onPacketReceived(s.start.Add(time.Second))
	s.idleNetworkDetector.onPacketSent(s.start.Add(5 * time.Second))
	if s.idleNetworkDetector.lastNetworkActivityTime() != s.start.Add(4*time.Second) {
		t.Fatal("a reordered read or additional write restarted the idle timer")
	}
	due := s.start.Add(6 * time.Second)
	if got := s.nextAlarm(time.Time{}); got != due {
		t.Fatal("handshake deadline", got)
	}
	if e, ok := s.fireAlarms(due, nil, nil).(*ConnectionError); !ok || e.internal != qNetworkIdleTimeout {
		t.Fatal("an exact tie must select the idle timeout", e)
	}
	s.idleNetworkDetector.onPacketReceived(s.start.Add(5 * time.Second))
	if e, ok := s.fireAlarms(due, nil, nil).(*ConnectionError); !ok || e.internal != qHandshakeTimeout {
		t.Fatal("expected handshake timeout", e)
	}
}

func TestAckAlarmAfterHandshakeKeysDropped(t *testing.T) {
	for _, level := range []encryptionLevel{initial, handshake} {
		for _, delay := range []time.Duration{0, alarmGranularity / 2, alarmGranularity, 20 * time.Millisecond} {
			s := initialTestHandshaker(t).session
			deadline := s.start.Add(time.Millisecond)
			s.ackAlarm = deadline
			retired := &s.received.receivedPacketManagers[getPacketNumberSpace(level)]
			retired.ackTimeout, retired.updated = deadline, true
			var want time.Time
			if delay != 0 {
				app := &s.received.receivedPacketManagers[applicationData]
				app.ackTimeout, app.updated = deadline.Add(delay), true
				want = app.ackTimeout
				if delay < alarmGranularity {
					want = deadline
				}
			}
			if level == initial {
				s.neuterUnencryptedPackets(s.start)
			} else {
				s.onHandshakeComplete(s.start)
			}
			if !retired.ackTimeout.IsZero() || retired.updated || s.ackAlarm != want {
				t.Errorf("level %s, delay %s: retired %v, alarm %v, want %v", level, delay, retired.updated, s.ackAlarm, want)
			}
		}
	}
}

func TestKeepAliveGranularity(t *testing.T) {
	s := activeTestSession(t)
	stream := s.createStream(0)
	s.setPingAlarm(s.start)
	first := s.start.Add(pingTimeout)
	s.setPingAlarm(s.start.Add(time.Second - time.Microsecond))
	if s.pingManager.alarm != first {
		t.Fatal("rescheduled keep-alive less than a second later")
	}
	s.setPingAlarm(s.start.Add(time.Second))
	if s.pingManager.alarm != first.Add(time.Second) {
		t.Fatal("failed to extend keep-alive")
	}
	if err := s.fireAlarms(s.start.Add(5*time.Second), nil, nil); err != nil {
		t.Fatal(err)
	}
	if s.pingManager.alarm != first.Add(time.Second) {
		t.Fatal("a local wakeup postponed the ping")
	}
	stream.finReceived, stream.finSent = true, true
	s.streamDraining(stream)
	s.setPingAlarm(s.start.Add(6 * time.Second))
	if s.pingManager.alarm != first.Add(6*time.Second) {
		t.Fatal("outgoing draining stream lost its keep-alive alarm")
	}
	stream.closeWriteSide()
	stream.closeReadSide()
	s.setPingAlarm(s.start.Add(7 * time.Second))
	if !s.pingManager.alarm.IsZero() {
		t.Fatal("kept the alarm after the last outgoing stream closed")
	}
}

func TestKeepAliveSendsImmediately(t *testing.T) {
	for _, mode := range []string{"paced", "blocked", "backlog"} {
		t.Run(mode, func(t *testing.T) {
			s := activeTestSession(t)
			s.createStream(0)
			w := &chromiumPacketWriter{pending: make(chan []byte, 1)}
			s.writer = w
			s.setPingAlarm(s.start)
			now := s.pingManager.alarm
			if mode == "paced" {
				s.sendAlarm = now.Add(time.Millisecond)
			} else {
				copy(w.buffer[:], "outstanding")
				w.packet = w.buffer[:11]
				if mode == "backlog" {
					s.bufferedPackets.PushBack([]byte("older"))
				}
			}
			if err := s.fireAlarms(now, w, w.buffer[:]); err != nil {
				t.Fatal(err)
			}
			if s.sent.stats.pingFramesSent != 1 || !s.sent.unacked.hasInFlightPackets() ||
				!s.retransmissionAlarm.After(now) || !s.pingManager.alarm.After(now) {
				t.Fatal("keep-alive was deferred", s.sent.stats.pingFramesSent, s.retransmissionAlarm, s.pingManager.alarm)
			}
			if mode != "paced" {
				if string(w.packet) != "outstanding" || len(w.pending) != 0 {
					t.Fatal("overwrote a borrowed datagram")
				}
				if mode == "backlog" && string(s.writeQueuedPackets()) != "older" {
					t.Fatal("PING overtook an earlier datagram")
				}
				if err := w.onWriteComplete(datagramWrite{n: len(w.packet)}); err != nil {
					t.Fatal(err)
				}
				if err := s.writeIfNotBlocked(w, w.buffer[:], now); err != nil {
					t.Fatal(err)
				}
			}
			if len(w.pending) != 1 || s.hasQueuedData() {
				t.Fatal("expected one PING datagram")
			}
			_, frames := readApplicationFrames(t, s, <-w.pending)
			if len(frames) > 0 && frames[0].typ == fPadding {
				frames = frames[1:]
			}
			if len(frames) != 1 || frames[0].typ != fPing {
				t.Fatalf("keep-alive frames: %+v", frames)
			}
		})
	}
}

func TestEarlierLossAlarmCancelsBlackholeDetection(t *testing.T) {
	s := activeTestSession(t)
	m := s.sent
	for n := uint64(1); n <= 2; n++ {
		m.sendTestPacket(n, application, s.start, 1200, []quicFrame{{typ: fPing}}, false)
	}
	received := s.start.Add(time.Millisecond)
	m.onAckFrameStart(2, 0, received)
	m.onAckRange(2, 3)
	if got := m.onAckFrameEnd(received, application, nil); got != packetsNewlyAcked {
		t.Fatalf("ACK result %d", got)
	}
	s.retransmissionAlarm = m.loss.getLossTimeout()
	if s.retransmissionAlarm.IsZero() || !m.unacked.hasInFlightPackets() {
		t.Fatal("expected an outstanding packet with a loss deadline")
	}
	s.blackholeDetector.restartDetection(time.Time{}, s.retransmissionAlarm.Add(time.Microsecond), time.Time{})
	if err := s.fireAlarms(s.blackholeDetector.alarm, nil, nil); err != nil {
		t.Fatal(err)
	}
	if m.unacked.hasInFlightPackets() || !s.blackholeDetector.alarm.IsZero() {
		t.Fatal("loss timeout did not stop blackhole detection")
	}
}

func TestDuplicateNewConnectionIDDoesNotInstigateAck(t *testing.T) {
	s := activeTestSession(t)
	s.replaceInitialServerConnectionID("original")
	f := quicFrame{typ: fNewConnectionID, newID: &newConnectionIDFrame{sequenceNumber: 1, connectionID: "next"}}
	for pn := uint64(1); pn <= 2; pn++ {
		now := s.start.Add(time.Duration(pn) * time.Millisecond)
		if err := s.processUDPPacket(peerPacket(t, s, pn, f), now, now); err != nil {
			t.Fatal(err)
		}
		if s.shouldLastPacketInstigateAcks {
			t.Fatalf("packet %d retained ACK state after OnPacketComplete", pn)
		}
		if got := s.received.receivedPacketManagers[applicationData].numRetransmittablePacketsReceivedSinceLastAckSent; got != 1 {
			t.Fatalf("packet %d: %d packets elicited ACKs, want 1", pn, got)
		}
	}
	m := &s.peerIssuedCIDManager
	if _, err := m.onNewConnectionIDFrame(newConnectionIDFrame{sequenceNumber: 2, connectionID: "last", retirePriorTo: 2}); err != nil {
		t.Fatal(err)
	}
	s.replaceInitialServerConnectionID("replacement")
	if m.isConnectionIDNew("replacement") || !m.isConnectionIDNew("original") {
		t.Fatal("pending retirement used the old ID")
	}
	s.peerIssuedCIDManager.retireConnectionIDAlarm.fire()
	if s.creator.serverID != "last" || !m.isConnectionIDActive("last") || len(m.retiring) != 0 {
		t.Fatal("missing active ID after retirement")
	}
}

func TestMTUReductionAndBlackholeAlarm(t *testing.T) {
	s := activeTestSession(t)
	old := s.maxPacketLength()
	if s.maybeRevertToPreviousMTU() || !s.getPathMTUReductionDeadline(s.start).IsZero() {
		t.Fatal("unvalidated MTU reduction")
	}
	s.onPathMTUIncreased(uint16(old + 20))
	s.sent.sendTestPacket(1, application, s.start, old+20, []quicFrame{{typ: fPing}}, false)
	s.onForwardProgressMade(s.start)
	d := &s.blackholeDetector
	if d.pathMTUReductionDeadline != s.start.Add(s.sent.getNetworkBlackholeDelay(2)) || !d.pathMTUReductionDeadline.Before(d.blackholeDeadline) {
		t.Fatal("wrong MTU deadline", d.pathMTUReductionDeadline, d.blackholeDeadline)
	}
	due := s.start.Add(250 * time.Millisecond)
	d.restartDetection(due, due, due)
	if e, ok := s.fireAlarms(due, nil, nil).(*ConnectionError); !ok || e.internal != qTooManyRTOS {
		t.Fatal("blackhole error", e)
	}
	if !s.isPathDegrading || s.sent.stats.numPathDegrading != 1 || s.maxPacketLength() != old || s.previousValidatedMTU != 0 || d.isDetectionInProgress() {
		t.Fatal("coincident alarm did not process path and MTU first")
	}
}

func TestForwardProgressAfterPathDegrading(t *testing.T) {
	s := activeTestSession(t)
	s.sent.sendTestPacket(1, application, s.start, 1200, []quicFrame{{typ: fPing}}, false)
	s.onForwardProgressMade(s.start)
	d := &s.blackholeDetector
	due := d.pathDegradingDeadline
	if err := s.fireAlarms(due, nil, nil); err != nil || !s.isPathDegrading || d.alarm != d.blackholeDeadline {
		t.Fatal("missing path degradation", err)
	}
	s.onForwardProgressMade(due)
	if s.isPathDegrading || s.sent.stats.numForwardProgressAfterPathDegrading != 1 || !d.pathDegradingDeadline.After(due) {
		t.Fatal("did not restart path detection")
	}
}

func TestRetransmissionAlarmAfterFlush(t *testing.T) {
	s := activeTestSession(t)
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.start)
	p := f.packetAtLevel(application)
	if p == nil || !p.addFrame(quicFrame{typ: fPing}, notRetransmission) || !f.flushCurrentPacket() {
		t.Fatal("scheduling PING", f.err)
	}
	if !s.pendingRetransmissionAlarm || !s.retransmissionAlarm.IsZero() {
		t.Fatal("alarm updated before coalesced packet completed")
	}
	if wire, err := f.flush(); err != nil || len(wire) == 0 {
		t.Fatal("missing datagram", err)
	}
	if s.pendingRetransmissionAlarm || s.creator.flusherAttached || s.retransmissionAlarm != s.sent.getRetransmissionTime(s.start) {
		t.Fatal("pending PTO not applied")
	}
}

func TestPTOWhileWriterBlocked(t *testing.T) {
	s := activeTestSession(t)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	copy(writer.buffer[:], "pending")
	writer.packet = writer.buffer[:7]
	st := s.createStream(0)
	st.sendBuffer.saveStreamData([]byte("probe"))
	st.sendBuffer.onStreamDataConsumed(5)
	s.sent.sendTestPacket(1, application, s.start, 100, []quicFrame{{typ: fStream, id: 0, dataLength: 5}}, false)
	s.creator.packetNumber = 1
	s.setRetransmissionAlarm(s.start)
	var now time.Time
	for i, want := range []uint64{3, 5} {
		if !s.retransmissionAlarm.After(now) {
			t.Fatal("PTO was not rearmed", now, s.retransmissionAlarm)
		}
		now = s.retransmissionAlarm
		if err := s.fireAlarm(retransmissionSlot, now, writer, writer.buffer[:]); err != nil {
			t.Fatal(err)
		}
		if s.inProbeTimeOut || s.creator.flusherAttached || s.creator.packetNumber != want || s.sent.pendingTimerTransmissionCount != 0 {
			t.Fatalf("PTO returned with flag %v, attached %v, packet %d, pending %d", s.inProbeTimeOut, s.creator.flusherAttached, s.creator.packetNumber, s.sent.pendingTimerTransmissionCount)
		}
		if string(writer.packet) != "pending" || len(writer.pending) != 0 || s.bufferedPackets.Size() != i+1 {
			t.Fatal("probe changed the in-flight datagram or bypassed the queue")
		}
	}
	for _, want := range []uint64{3, 5} {
		if err := writer.onWriteComplete(datagramWrite{n: len(writer.packet)}); err != nil {
			t.Fatal(err)
		}
		if err := s.writeIfNotBlocked(writer, writer.buffer[:], now); err != nil || len(writer.pending) != 1 {
			t.Fatal("probe missing after write completion", err)
		}
		h, frames := readApplicationFrames(t, s, <-writer.pending)
		if h.packetNumber != want || len(frames) != 1 || frames[0].typ != fStream || string(frames[0].data) != "probe" {
			t.Fatal("wrong probe", h, frames)
		}
	}
	if s.hasQueuedData() {
		t.Fatal("left queued packets")
	}
}

func TestPTOPrefersNewData(t *testing.T) {
	s := activeTestSession(t)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 2)}
	s.writer = writer
	st := s.createStream(0)
	st.sendBuffer.saveStreamData([]byte("old"))
	st.sendBuffer.onStreamDataConsumed(3)
	s.sent.sendTestPacket(1, application, s.start, 100, []quicFrame{{typ: fStream, id: 0, dataLength: 3}}, false)
	s.creator.packetNumber = 1
	s.setRetransmissionAlarm(s.start)
	if err := st.WriteOrBufferData([]byte("new"), false); err != nil {
		t.Fatal(err)
	}
	if err := s.fireAlarm(retransmissionSlot, s.retransmissionAlarm, writer, writer.buffer[:]); err != nil {
		t.Fatal(err)
	}
	if len(writer.pending) != 1 || s.hasQueuedData() || s.inProbeTimeOut || s.sent.pendingTimerTransmissionCount != 0 ||
		s.sent.unacked.getTransmissionInfo(1).state != outstanding {
		t.Fatal("PTO retransmitted old data after a new packet")
	}
	h, frames := readApplicationFrames(t, s, <-writer.pending)
	if h.packetNumber != 3 || len(frames) != 1 || frames[0].typ != fStream || frames[0].offset != 3 || string(frames[0].data) != "new" {
		t.Fatal("expected new data first", h, frames)
	}
}

func TestUndecryptableAlarmFlushesAck(t *testing.T) {
	s := activeTestSession(t)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	packet := peerPacket(t, s, 8, quicFrame{typ: fPing}, quicFrame{typ: fPadding, value: 2})
	s.lastReceivedPacketInfo = receivedPacketInfo{receiptTime: s.start, now: s.start, length: uint64(len(packet)), packetNumber: noPacketNumber}
	s.queueUndecryptablePacket(packet, application)
	ack := &s.received.receivedPacketManagers[applicationData]
	now := s.start.Add(ack.localMaxAckDelay + time.Millisecond)
	s.processUndecryptablePacketsAlarm = now
	if err := s.fireAlarm(processUndecryptablePacketsSlot, now, writer, writer.buffer[:]); err != nil {
		t.Fatal(err)
	}
	if len(s.undecryptablePackets) != 0 || s.creator.flusherAttached || !s.processUndecryptablePacketsAlarm.IsZero() {
		t.Fatal("undecryptable packet alarm did not finish")
	}
	if len(writer.pending) != 1 || !ack.ackTimeout.IsZero() {
		t.Fatal("overdue ACK not flushed on alarm", len(writer.pending), ack.ackTimeout)
	}
	_, frames := readApplicationFrames(t, s, <-writer.pending)
	if len(frames) == 0 || frames[0].typ != fAck || largestAcked(frames[0].ack) != 8 {
		t.Fatal("ACK after retry", frames)
	}
}

func TestAlarmSendAndAckOrdering(t *testing.T) {
	for _, sendFirst := range []bool{false, true} {
		s := activeTestSession(t)
		writer := &chromiumPacketWriter{pending: make(chan []byte, 2)}
		now := s.start.Add(time.Millisecond)
		ack := &s.received.receivedPacketManagers[applicationData]
		ack.recordPacketReceived(&packetHeader{packetNumber: 8}, now)
		ack.ackTimeout = now
		s.sendAlarm = now
		if !sendFirst {
			ack.ackTimeout = now.Add(-time.Microsecond)
		}
		s.ackAlarm = ack.ackTimeout
		s.writer = writer
		st := s.createStream(0)
		if err := st.WriteOrBufferData([]byte("pending"), false); err != nil {
			t.Fatal(err)
		}
		dst := make([]byte, maxOutgoingPacketSize)
		if err := s.fireAlarms(now, writer, dst); err != nil || len(writer.pending) != 1 || !ack.ackTimeout.IsZero() || !s.sendAlarm.IsZero() {
			t.Fatal("alarm dispatch", err, len(writer.pending), ack.ackTimeout, s.sendAlarm)
		}
		_, frames := readApplicationFrames(t, s, <-writer.pending)
		if len(frames) == 0 || frames[0].typ != fAck || (st.sendBuffer.streamBytesWritten != 0) != sendFirst {
			t.Fatal("expected only the earlier ACK to suppress the send while blocked", sendFirst, frames)
		}
		ack.recordPacketReceived(&packetHeader{packetNumber: 9}, now)
		ack.ackTimeout, s.ackAlarm = now, now
		if err := s.fireAlarms(now, writer, dst); err != nil || len(writer.pending) != 0 || ack.ackTimeout.IsZero() || !s.ackAlarm.IsZero() {
			t.Fatal("pending ACK consumed with writer blocked", err)
		}
		if err := writer.onWriteComplete(datagramWrite{n: len(writer.packet)}); err != nil {
			t.Fatal(err)
		}
		if err := s.writeIfNotBlocked(writer, dst, now); err != nil || len(writer.pending) != 1 || !ack.ackTimeout.IsZero() {
			t.Fatal("pending ACK not released", err)
		}
	}
}

func TestPathResponseRespectsScheduledSend(t *testing.T) {
	s := activeTestSession(t)
	w := &chromiumPacketWriter{pending: make(chan []byte, 2)}
	s.writer = w
	st := s.createStream(0)
	if err := st.WriteOrBufferData([]byte("waiting"), false); err != nil {
		t.Fatal(err)
	}
	// The pacer scheduled the STREAM before this read callback. Its
	// deadline has passed, but OnSendAlarm has not run yet.
	s.pauseStreamWrites()
	now := s.start.Add(time.Millisecond)
	s.sendAlarm = now.Add(-time.Microsecond)
	pkt := peerPacket(t, s, 1, quicFrame{typ: fPathChallenge, data: []byte("12345678")})
	if err := s.processUDPPacket(pkt, now, now); err != nil {
		t.Fatal(err)
	}
	if len(w.pending) != 1 {
		t.Fatal("missing path response")
	}
	_, frames := readApplicationFrames(t, s, <-w.pending)
	if len(frames) != 2 || frames[0].typ != fPadding || frames[1].typ != fPathResponse ||
		st.sendBuffer.streamBytesWritten != 0 || s.sendAlarm.IsZero() {
		t.Fatalf("read callback ran the send alarm early: %+v", frames)
	}
	if err := s.fireAlarms(now, w, w.buffer[:]); err != nil || !s.sendAlarm.IsZero() || len(w.pending) != 0 {
		t.Fatal("send alarm should wait for writer", err)
	}
	if err := w.onWriteComplete(datagramWrite{n: len(w.packet)}); err != nil {
		t.Fatal(err)
	}
	if err := s.writeIfNotBlocked(w, w.buffer[:], now); err != nil || len(w.pending) != 1 {
		t.Fatal("missing queued stream", err)
	}
	_, frames = readApplicationFrames(t, s, <-w.pending)
	if len(frames) == 0 || frames[len(frames)-1].typ != fStream || string(frames[len(frames)-1].data) != "waiting" {
		t.Fatalf("pending stream did not resume: %+v", frames)
	}
}

func TestConnectionIDRetirementAlarm(t *testing.T) {
	s := activeTestSession(t)
	s.replaceInitialServerConnectionID("old")
	m := &s.peerIssuedCIDManager
	send := func(n, prior uint64, id connectionID) {
		t.Helper()
		f := newConnectionIDFrame{sequenceNumber: n, retirePriorTo: prior, connectionID: id, statelessResetToken: [16]byte{byte(n)}}
		if dup, err := m.onNewConnectionIDFrame(f); dup || err != nil {
			t.Fatal(dup, err)
		}
	}
	send(1, 1, "one")
	if !m.retireConnectionIDAlarm.isSet() || s.creator.serverID != "old" || s.nextAlarm(time.Time{}) != m.retireConnectionIDAlarm.deadline {
		t.Fatal("rotation occurred inside frame parsing")
	}
	s.peerIssuedCIDManager.retireConnectionIDAlarm.fire()
	if s.creator.serverID != "one" || s.peerResetToken[0] != 1 || s.sent.stats.numRetireConnectionIDSent != 1 {
		t.Fatal("new default path was not installed on alarm")
	}
	send(3, 3, "three")
	due := m.retireConnectionIDAlarm.deadline
	send(2, 0, "delayed")
	if due.IsZero() || m.retireConnectionIDAlarm.deadline != due || len(m.retiring) != 2 || s.creator.serverID != "one" || s.peerResetToken[0] != 1 {
		t.Fatal("out-of-order ID rescheduled the alarm or overwrote the current path token")
	}
	s.peerIssuedCIDManager.retireConnectionIDAlarm.fire()
	if m.retireConnectionIDAlarm.isSet() || s.creator.serverID != "three" || s.peerResetToken[0] != 3 || s.sent.stats.numRetireConnectionIDSent != 3 {
		t.Fatal("rotation did not consume both queued sequence numbers")
	}
	send(4, 0, "four")
	if m.consumeOneUnusedConnectionID() == nil {
		t.Fatal("unused CID")
	}
	s.retirePeerIssuedConnectionIDsNoLongerOnPath()
	if len(m.active) != 1 || m.active[0].connectionID != "three" || len(m.retiring) != 1 || m.retiring[0].sequenceNumber != 4 || !m.retireConnectionIDAlarm.isSet() {
		t.Fatal("unreferenced active ID remained on the path")
	}
	s.peerIssuedCIDManager.retireConnectionIDAlarm.fire()
	if s.creator.serverID != "three" || s.sent.stats.numRetireConnectionIDSent != 4 {
		t.Fatal("retiring another path changed the current path")
	}
}
