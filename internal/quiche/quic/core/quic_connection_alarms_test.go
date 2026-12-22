package core

import (
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

// Packet fixtures set the transport clock explicitly. Receiving a datagram
// does not advance this clock to its receipt time.
type mockClock struct{ t time.Time }

func (c mockClock) approximateNow() time.Time { return c.now() }
func (c mockClock) now() time.Time            { return c.t }
func (c mockClock) wallNow() time.Time        { return c.t.Round(0) }

func (conn *quicConnection) setTestTime(t time.Time) {
	conn.clock = mockClock{t}
	if conn.sentPacketManager != nil {
		conn.sentPacketManager.clock = conn.clock
	}
	conn.peerIssuedCIDManager.clock = conn.clock
}

// A stopped pump lets tests fire individual alarms at exact deadlines.
func testAlarmFactory() quicChromiumAlarmFactory {
	return quicChromiumAlarmFactory{taskRunner: base.NewSingleThreadTaskExecutor().TaskRunner()}
}

// Framer and packet fixtures can build a connection without a session pool.
func (conn *quicConnection) initTestAlarms() {
	conn.setTestTime(time.Unix(0, 0))
	conn.alarms.initialize(conn, testAlarmFactory())
	conn.blackholeDetector = networkBlackholeDetector{delegate: conn, alarm: alarmProxy{&conn.alarms, networkBlackholeDetectorSlot}}
	conn.idleNetworkDetector = newIdleNetworkDetector(conn, conn.stats.start)
	conn.pingManager = pingManager{delegate: conn, alarm: alarmProxy{&conn.alarms, pingSlot}, keepAliveTimeout: PingTimeout}
}

func (conn *quicConnection) nextAlarm(retryAt time.Time) time.Time {
	var alarms alarmMultiplexer
	alarms.initialize(conn, testAlarmFactory())
	alarms.deadlines = conn.alarms.deadlines
	alarms.rescheduleUnderlyingAlarms()
	at := earlier(alarms.nowAlarm.deadline, alarms.laterAlarm.deadline)
	at = earlier(at, conn.peerIssuedCIDManager.retireConnectionIDAlarm.deadline)
	return earlier(at, retryAt)
}

func TestAlarmMultiplexerReschedule(t *testing.T) {
	now := time.Unix(1, 0)
	for _, shift := range []time.Duration{-time.Millisecond, -999 * time.Microsecond, 999 * time.Microsecond, time.Millisecond} {
		conn := &activeTestSession(t).quicConnection
		fires := 0
		m := &conn.alarms
		m.initialize(conn, testAlarmFactory())
		m.nowAlarm.delegate = func() { fires++ }
		m.laterAlarm.delegate = m.nowAlarm.delegate
		first := now.Add(5 * time.Millisecond)
		conn.alarms.deadlines[sendSlot] = first
		conn.setTestTime(now)
		m.rescheduleUnderlyingAlarms()
		if m.laterAlarm.deadline != first || !m.laterAlarm.timer.IsRunning() {
			t.Fatal(m.laterAlarm.deadline)
		}
		// The future alarm keeps its deadline across a slot change.
		conn.alarms.deadlines[sendSlot] = time.Time{}
		conn.alarms.deadlines[ackSlot] = first.Add(shift)
		want := conn.alarms.deadlines[ackSlot]
		if shift.Abs() < time.Millisecond {
			want = first
		}
		m.rescheduleUnderlyingAlarms()
		if m.laterAlarm.deadline != want {
			t.Fatalf("shift %v: got %v, want %v", shift, m.laterAlarm.deadline, want)
		}
		conn.alarms.deadlines[sendSlot] = now
		m.rescheduleUnderlyingAlarms()
		if m.nowAlarm.deadline != now || m.laterAlarm.deadline != want || !m.nowAlarm.timer.IsRunning() || !m.laterAlarm.timer.IsRunning() {
			t.Fatal("immediate slot displaced the future alarm")
		}
		m.nowAlarm.fire()
		m.nowAlarm.fire()
		if fires != 1 || m.nowAlarm.isSet() || m.laterAlarm.deadline != want {
			t.Fatal("immediate alarm did not fire once")
		}
		conn.alarms.deadlines[sendSlot] = time.Time{}
		m.laterAlarm.fire()
		if fires != 2 || m.laterAlarm.isSet() {
			t.Fatal("future alarm did not fire")
		}
		conn.setTestTime(want)
		conn.alarms.fireAlarms()
		if conn.err != nil {
			t.Fatal(conn.err)
		}
		m.rescheduleUnderlyingAlarms()
		if want.Before(first.Add(shift)) {
			if m.laterAlarm.deadline != first.Add(shift) {
				t.Fatal("early platform wake did not arm remaining delay", m.laterAlarm.deadline)
			}
		} else if m.laterAlarm.isSet() || m.nowAlarm.isSet() {
			t.Fatal("consumed ACK remained scheduled")
		}
	}
}

func TestPacketFlusherDefersUnderlyingAlarms(t *testing.T) {
	s := activeTestSession(t)
	s.idleNetworkDetector.setTimeouts(infiniteDuration, infiniteDuration)
	now := s.stats.start
	s.setTestTime(now)
	outer := s.scopedPacketFlusher()
	s.ackAlarm().set(now)
	inner := s.scopedPacketFlusher()
	s.sendAlarm().set(now.Add(time.Second))
	inner.clear()
	if !s.ackAlarm().isSet() || !s.sendAlarm().isSet() || s.alarms.nowAlarm.isSet() || s.alarms.laterAlarm.isSet() {
		t.Fatal("inner scope changed the underlying timers")
	}
	s.ackAlarm().cancel()
	outer.clear()
	if s.alarms.nowAlarm.isSet() || s.alarms.laterAlarm.deadline != s.sendAlarm().deadline() {
		t.Fatal("outer scope did not publish the remaining deadline")
	}
	s.cancelAllAlarms()
	s.sendAlarm().set(now)
	s.ackAlarm().update(now, 0)
	if s.alarms.deadlines != ([alarmSlotCount]time.Time{}) || s.alarms.nowAlarm.isSet() || s.alarms.laterAlarm.isSet() {
		t.Fatal("cancelled connection allowed an alarm to be armed")
	}
}

func TestAlarmMultiplexerIndependentDeadlines(t *testing.T) {
	s := activeTestSession(t)
	s.replaceInitialServerConnectionID("old")
	now := s.stats.start
	s.alarms.deadlines[sendSlot], s.alarms.deadlines[ackSlot] = now, now
	s.alarms.deadlines[retransmissionSlot] = now.Add(3 * time.Millisecond)
	retire := &s.peerIssuedCIDManager.retireConnectionIDAlarm
	retire.set(now.Add(time.Millisecond))
	s.setTestTime(now)
	s.alarms.rescheduleUnderlyingAlarms()
	if !s.alarms.nowAlarm.isSet() || s.alarms.laterAlarm.deadline != s.alarms.deadlines[retransmissionSlot] ||
		!retire.timer.IsRunning() || retire.deadline != now.Add(time.Millisecond) {
		t.Fatal("connection ID retirement and transport alarms must be independent")
	}
	s.alarms.cancelAllAlarms()
	s.alarms.rescheduleUnderlyingAlarms()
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
	newHandshake := func() *Session {
		s := activeTestSession(t)
		s.cryptoStream.state = handshakeStart
		s.sentPacketManager.handshakeFinished = false
		s.config().maxTimeBeforeCryptoHandshake = 6 * time.Second
		s.config().maxIdleTimeBeforeCryptoHandshake = 3 * time.Second
		s.setNetworkTimeouts(s.config().maxTimeBeforeCryptoHandshake, s.config().maxIdleTimeBeforeCryptoHandshake)
		return s
	}
	// The detector starts before QuicConnection records its creation time.
	s := newHandshake()
	s.maxUndecryptablePackets = 0
	if s.shouldEnqueueUndecryptablePacket(handshake, false) {
		t.Fatal("queued with zero configured allowance")
	}
	if got := s.idleNetworkDetector.alarm.deadline(); got != s.idleNetworkDetector.startTime.Add(2*time.Second) {
		t.Fatal("idle deadline", got)
	}
	s.idleNetworkDetector.onPacketReceived(s.idleNetworkDetector.startTime.Add(3 * time.Second))
	s.idleNetworkDetector.onPacketSent(s.idleNetworkDetector.startTime.Add(4 * time.Second))
	s.idleNetworkDetector.onPacketReceived(s.idleNetworkDetector.startTime.Add(time.Second))
	s.idleNetworkDetector.onPacketSent(s.idleNetworkDetector.startTime.Add(5 * time.Second))
	if s.idleNetworkDetector.lastNetworkActivityTime() != s.idleNetworkDetector.startTime.Add(4*time.Second) {
		t.Fatal("a reordered read or additional write restarted the idle timer")
	}
	due := s.idleNetworkDetector.startTime.Add(6 * time.Second)
	if got := s.nextAlarm(time.Time{}); got != due {
		t.Fatal("handshake deadline", got)
	}
	s.setTestTime(due)
	s.alarms.fireAlarms()
	if e, ok := s.err.(*ConnectionError); !ok || e.internal != qNetworkIdleTimeout {
		t.Fatal("an exact tie must select the idle timeout", e)
	}
	s = newHandshake()
	due = s.idleNetworkDetector.startTime.Add(6 * time.Second)
	s.idleNetworkDetector.onPacketReceived(s.idleNetworkDetector.startTime.Add(5 * time.Second))
	s.setTestTime(due)
	s.alarms.fireAlarms()
	if e, ok := s.err.(*ConnectionError); !ok || e.internal != qHandshakeTimeout {
		t.Fatal("expected handshake timeout", e)
	}
}

func TestAckAlarmAfterHandshakeKeysDropped(t *testing.T) {
	for _, level := range []encryptionLevel{initial, handshake} {
		for _, delay := range []time.Duration{0, alarmGranularity / 2, alarmGranularity, 20 * time.Millisecond} {
			s := initialTestHandshaker(t).session
			deadline := s.stats.start.Add(time.Millisecond)
			s.alarms.deadlines[ackSlot] = deadline
			retired := &s.uberReceivedPacketManager.receivedPacketManagers[getPacketNumberSpace(level)]
			retired.ackTimeout, retired.ackFrameUpdated = deadline, true
			var want time.Time
			if delay != 0 {
				app := &s.uberReceivedPacketManager.receivedPacketManagers[applicationData]
				app.ackTimeout, app.ackFrameUpdated = deadline.Add(delay), true
				want = app.ackTimeout
				if delay < alarmGranularity {
					want = deadline
				}
			}
			if level == initial {
				s.neuterUnencryptedPackets()
			} else {
				s.onHandshakeComplete()
			}
			if !retired.ackTimeout.IsZero() || retired.ackFrameUpdated || s.alarms.deadlines[ackSlot] != want {
				t.Errorf("level %s, delay %s: retired %v, alarm %v, want %v", level, delay, retired.ackFrameUpdated, s.alarms.deadlines[ackSlot], want)
			}
		}
	}
}

func TestKeepAliveGranularity(t *testing.T) {
	s := activeTestSession(t)
	stream := s.createStream(0)
	s.setPingAlarm()
	first := s.stats.start.Add(PingTimeout)
	s.setTestTime(s.stats.start.Add(time.Second - time.Microsecond))
	s.setPingAlarm()
	if s.pingManager.alarm.deadline() != first {
		t.Fatal("rescheduled keep-alive less than a second later")
	}
	s.setTestTime(s.stats.start.Add(time.Second))
	s.setPingAlarm()
	if s.pingManager.alarm.deadline() != first.Add(time.Second) {
		t.Fatal("failed to extend keep-alive")
	}
	s.setTestTime(s.stats.start.Add(5 * time.Second))
	s.alarms.fireAlarms()
	if s.err != nil {
		t.Fatal(s.err)
	}
	if s.pingManager.alarm.deadline() != first.Add(time.Second) {
		t.Fatal("a local wakeup postponed the ping")
	}
	stream.finReceived, stream.finSent = true, true
	s.streamDraining(stream.id)
	stream.wasDraining = true
	s.setTestTime(s.stats.start.Add(6 * time.Second))
	s.setPingAlarm()
	if s.pingManager.alarm.deadline() != first.Add(6*time.Second) {
		t.Fatal("outgoing draining stream lost its keep-alive alarm")
	}
	stream.closeWriteSide()
	stream.frameHandler().CloseReadSide()
	s.setTestTime(s.stats.start.Add(7 * time.Second))
	s.setPingAlarm()
	if !s.pingManager.alarm.deadline().IsZero() {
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
			s.setPingAlarm()
			now := s.pingManager.alarm.deadline()
			if mode == "paced" {
				s.alarms.deadlines[sendSlot] = now.Add(time.Millisecond)
			} else {
				copy(w.buffer[:], "outstanding")
				w.packet = w.buffer[:11]
				if mode == "backlog" {
					s.bufferedPackets.PushBack([]byte("older"))
				}
			}
			s.setTestTime(now)
			s.alarms.fireAlarms()
			if s.err != nil {
				t.Fatal(s.err)
			}
			if s.stats.pingFramesSent != 1 || !s.sentPacketManager.unackedPackets.hasInFlightPackets() ||
				!s.alarms.deadlines[retransmissionSlot].After(now) || !s.pingManager.alarm.deadline().After(now) {
				t.Fatal("keep-alive was deferred", s.stats.pingFramesSent, s.alarms.deadlines[retransmissionSlot], s.pingManager.alarm.deadline())
			}
			if mode != "paced" {
				if string(w.packet) != "outstanding" || len(w.pending) != 0 {
					t.Fatal("overwrote a borrowed datagram")
				}
				if mode == "backlog" && string(s.popBufferedPacket()) != "older" {
					t.Fatal("PING overtook an earlier datagram")
				}
				w.onWriteComplete(datagramWrite{n: len(w.packet)})
				s.writeIfNotBlocked()
				if s.err != nil {
					t.Fatal(s.err)
				}
			}
			if len(w.pending) != 1 || s.hasQueuedData() {
				t.Fatal("expected one PING datagram")
			}
			_, frames := readApplicationFrames(t, s, <-w.pending)
			if len(frames) > 0 && frames[0].typ == framePadding {
				frames = frames[1:]
			}
			if len(frames) != 1 || frames[0].typ != framePing {
				t.Fatalf("keep-alive frames: %+v", frames)
			}
		})
	}
}

func TestEarlierLossAlarmCancelsBlackholeDetection(t *testing.T) {
	s := activeTestSession(t)
	m := s.sentPacketManager
	for n := uint64(1); n <= 2; n++ {
		m.sendTestPacket(n, application, s.stats.start, 1200, []quicFrame{pingFrame{}.quicFrame()}, false)
	}
	received := s.stats.start.Add(time.Millisecond)
	m.onAckFrameStart(2, 0, received)
	m.onAckRange(2, 3)
	if got := m.onAckFrameEnd(received, application, nil); got != packetsNewlyAcked {
		t.Fatalf("ACK result %d", got)
	}
	s.alarms.deadlines[retransmissionSlot] = m.lossAlgorithm.getLossTimeout()
	if s.alarms.deadlines[retransmissionSlot].IsZero() || !m.unackedPackets.hasInFlightPackets() {
		t.Fatal("expected an outstanding packet with a loss deadline")
	}
	s.blackholeDetector.restartDetection(time.Time{}, s.alarms.deadlines[retransmissionSlot].Add(time.Microsecond), time.Time{})
	s.setTestTime(s.blackholeDetector.alarm.deadline())
	s.alarms.fireAlarms()
	if s.err != nil {
		t.Fatal(s.err)
	}
	if m.unackedPackets.hasInFlightPackets() || !s.blackholeDetector.alarm.deadline().IsZero() {
		t.Fatal("loss timeout did not stop blackhole detection")
	}
}

func TestDuplicateNewConnectionIDDoesNotInstigateAck(t *testing.T) {
	s := activeTestSession(t)
	s.replaceInitialServerConnectionID("original")
	f := newConnectionIDFrame{sequenceNumber: 1, connectionID: "next"}.quicFrame()
	for pn := uint64(1); pn <= 2; pn++ {
		now := s.stats.start.Add(time.Duration(pn) * time.Millisecond)
		s.setTestTime(now)
		s.processUDPPacket(s.reader, peerPacket(t, s, pn, f), now)
		if s.err != nil {
			t.Fatal(s.err)
		}
		if s.shouldLastPacketInstigateAcks {
			t.Fatalf("packet %d retained ACK state after OnPacketComplete", pn)
		}
		if got := s.uberReceivedPacketManager.receivedPacketManagers[applicationData].numRetransmittablePacketsReceivedSinceLastAckSent; got != 1 {
			t.Fatalf("packet %d: %d packets elicited ACKs, want 1", pn, got)
		}
	}
	m := &s.peerIssuedCIDManager
	if code, _, _ := m.onNewConnectionIDFrame(newConnectionIDFrame{sequenceNumber: 2, connectionID: "last", retirePriorTo: 2}); code != qNoError {
		t.Fatal(code)
	}
	s.replaceInitialServerConnectionID("replacement")
	if m.isConnectionIDNew(&newConnectionIDFrame{connectionID: "replacement"}) || !m.isConnectionIDNew(&newConnectionIDFrame{connectionID: "original"}) {
		t.Fatal("pending retirement used the old ID")
	}
	s.peerIssuedCIDManager.retireConnectionIDAlarm.fire()
	if s.packetCreator.serverConnectionID != "last" || !m.isConnectionIDActive("last") || len(m.toBeRetiredConnectionIDData) != 0 {
		t.Fatal("missing active ID after retirement")
	}
}

func TestMTUReductionAndBlackholeAlarm(t *testing.T) {
	s := activeTestSession(t)
	old := s.MaxPacketLength()
	if s.maybeRevertToPreviousMTU() || !s.getPathMTUReductionDeadline().IsZero() {
		t.Fatal("unvalidated MTU reduction")
	}
	s.onPathMTUIncreased(uint16(old + 20))
	s.sentPacketManager.sendTestPacket(1, application, s.stats.start, old+20, []quicFrame{pingFrame{}.quicFrame()}, false)
	s.onForwardProgressMade()
	d := &s.blackholeDetector
	if d.pathMTUReductionDeadline != s.stats.start.Add(s.sentPacketManager.getNetworkBlackholeDelay(2)) || !d.pathMTUReductionDeadline.Before(d.blackholeDeadline) {
		t.Fatal("wrong MTU deadline", d.pathMTUReductionDeadline, d.blackholeDeadline)
	}
	due := s.stats.start.Add(250 * time.Millisecond)
	d.restartDetection(due, due, due)
	s.setTestTime(due)
	s.alarms.fireAlarms()
	if e, ok := s.err.(*ConnectionError); !ok || e.internal != qTooManyRTOS {
		t.Fatal("blackhole error", e)
	}
	if !s.isPathDegrading || s.stats.numPathDegrading != 1 || s.MaxPacketLength() != old || s.previousValidatedMTU != 0 || d.isDetectionInProgress() {
		t.Fatal("coincident alarm did not process path and MTU first")
	}
}

func TestForwardProgressAfterPathDegrading(t *testing.T) {
	s := activeTestSession(t)
	s.sentPacketManager.sendTestPacket(1, application, s.stats.start, 1200, []quicFrame{pingFrame{}.quicFrame()}, false)
	s.onForwardProgressMade()
	d := &s.blackholeDetector
	due := d.pathDegradingDeadline
	s.setTestTime(due)
	s.alarms.fireAlarms()
	if s.err != nil || !s.isPathDegrading || d.alarm.deadline() != d.blackholeDeadline {
		t.Fatal("missing path degradation", s.err)
	}
	s.onForwardProgressMade()
	if s.isPathDegrading || s.stats.numForwardProgressAfterPathDegrading != 1 || !d.pathDegradingDeadline.After(due) {
		t.Fatal("did not restart path detection")
	}
}

func TestRetransmissionAlarmAfterFlush(t *testing.T) {
	s := activeTestSession(t)
	f := s.captureFlusher(s.stats.start)
	p := &s.packetCreator
	if p.packet.encryptionLevel != application || !p.addFrame(pingFrame{}.quicFrame(), notRetransmission) {
		t.Fatal("scheduling PING")
	}
	p.flushCurrentPacket()
	if s.err != nil {
		t.Fatal(s.err)
	}
	if !s.pendingRetransmissionAlarm || !s.alarms.deadlines[retransmissionSlot].IsZero() {
		t.Fatal("alarm updated before coalesced packet completed")
	}
	// The outer scope can stay open past the first probe deadline.
	flushTime := s.stats.start.Add(time.Second)
	s.setTestTime(flushTime)
	if wire := f.capture(); s.err != nil || len(wire) == 0 {
		t.Fatal("missing datagram", s.err)
	}
	if s.retransmissionAlarm().deadline() != flushTime {
		t.Fatal("PTO was scheduled in the past", s.retransmissionAlarm().deadline())
	}
	if s.pendingRetransmissionAlarm || s.packetCreator.flusherAttached || s.alarms.deadlines[retransmissionSlot] != s.sentPacketManager.getRetransmissionTime() {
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
	s.sentPacketManager.sendTestPacket(1, application, s.stats.start, 100, []quicFrame{streamFrame{streamID: 0, dataLength: 5}.quicFrame()}, false)
	s.packetCreator.packet.packetNumber = 1
	s.setRetransmissionAlarm()
	var now time.Time
	for i, want := range []uint64{3, 5} {
		if !s.alarms.deadlines[retransmissionSlot].After(now) {
			t.Fatal("PTO was not rearmed", now, s.alarms.deadlines[retransmissionSlot])
		}
		now = s.alarms.deadlines[retransmissionSlot]
		s.setTestTime(now)
		s.alarms.fire(retransmissionSlot)
		if s.err != nil {
			t.Fatal(s.err)
		}
		if s.inProbeTimeOut || s.packetCreator.flusherAttached || s.packetCreator.packet.packetNumber != want || s.sentPacketManager.pendingTimerTransmissionCount != 0 {
			t.Fatalf("PTO returned with flag %v, attached %v, packet %d, pending %d", s.inProbeTimeOut, s.packetCreator.flusherAttached, s.packetCreator.packet.packetNumber, s.sentPacketManager.pendingTimerTransmissionCount)
		}
		if string(writer.packet) != "pending" || len(writer.pending) != 0 || s.bufferedPackets.Size() != i+1 {
			t.Fatal("probe changed the in-flight datagram or bypassed the queue")
		}
	}
	writer.onWriteComplete(datagramWrite{n: len(writer.packet)})
	s.writeIfNotBlocked()
	defer writer.releaseBatch()
	if s.err != nil || len(writer.pending) != 1 || writer.batch == nil || writer.batch.count != 2 {
		t.Fatal("expected both queued probes on write completion", s.err)
	}
	<-writer.pending
	for i, want := range []uint64{3, 5} {
		h, frames := readApplicationFrames(t, s, writer.batch.packet(i))
		if h.packetNumber != want || len(frames) != 1 || frames[0].typ != frameStream || string(frames[0].streamFrame.dataBuffer) != "probe" {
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
	st := s.createStream(0)
	st.sendBuffer.saveStreamData([]byte("old"))
	st.sendBuffer.onStreamDataConsumed(3)
	s.sentPacketManager.sendTestPacket(1, application, s.stats.start, 100, []quicFrame{streamFrame{streamID: 0, dataLength: 3}.quicFrame()}, false)
	s.packetCreator.packet.packetNumber = 1
	s.setRetransmissionAlarm()
	st.WriteOrBufferData([]byte("new"), false)
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	s.writer = writer
	s.setTestTime(s.alarms.deadlines[retransmissionSlot])
	s.alarms.fire(retransmissionSlot)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if len(writer.pending) != 1 || s.hasQueuedData() || s.inProbeTimeOut || s.sentPacketManager.pendingTimerTransmissionCount != 0 ||
		s.sentPacketManager.unackedPackets.getTransmissionInfo(1).state != outstanding {
		t.Fatal("PTO retransmitted old data after a new packet")
	}
	h, frames := readApplicationFrames(t, s, <-writer.pending)
	if h.packetNumber != 3 || len(frames) != 1 || frames[0].typ != frameStream || frames[0].streamFrame.offset != 3 || string(frames[0].streamFrame.dataBuffer) != "new" {
		t.Fatal("expected new data first", h, frames)
	}
}

func TestUndecryptableAlarmFlushesAck(t *testing.T) {
	s := activeTestSession(t)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	packet := peerPacket(t, s, 8, pingFrame{}.quicFrame(), paddingFrame{numPaddingBytes: 2}.quicFrame())
	s.lastReceivedPacketInfo = receivedPacketInfo{receiptTime: s.stats.start, length: uint64(len(packet)), packetNumber: noPacketNumber}
	s.queueUndecryptablePacket(packet, application)
	ack := &s.uberReceivedPacketManager.receivedPacketManagers[applicationData]
	now := s.stats.start.Add(ack.localMaxAckDelay + time.Millisecond)
	s.alarms.deadlines[processUndecryptablePacketsSlot] = now
	s.setTestTime(now)
	s.alarms.fire(processUndecryptablePacketsSlot)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if len(s.undecryptablePackets) != 0 || s.packetCreator.flusherAttached || !s.alarms.deadlines[processUndecryptablePacketsSlot].IsZero() {
		t.Fatal("undecryptable packet alarm did not finish")
	}
	if len(writer.pending) != 1 || !ack.ackTimeout.IsZero() {
		t.Fatal("overdue ACK not flushed on alarm", len(writer.pending), ack.ackTimeout)
	}
	_, frames := readApplicationFrames(t, s, <-writer.pending)
	if len(frames) == 0 || frames[0].typ != frameAck || largestAcked(frames[0].ackFrame) != 8 {
		t.Fatal("ACK after retry", frames)
	}
	if delay := frames[0].ackFrame.ackDelayTime; delay != now.Sub(s.stats.start) {
		t.Fatal("ACK did not preserve the queued packet's receipt time", delay)
	}
}

func TestAlarmSendAndAckOrdering(t *testing.T) {
	for _, sendFirst := range []bool{false, true} {
		s := activeTestSession(t)
		writer := &chromiumPacketWriter{pending: make(chan []byte, 2)}
		// Buffer the stream before arming the alarms. A blocked write
		// cancels an expired ACK.
		st := s.createStream(0)
		st.WriteOrBufferData([]byte("pending"), false)
		if err := st.session.err; err != nil {
			t.Fatal(err)
		}
		now := s.stats.start.Add(time.Millisecond)
		ack := &s.uberReceivedPacketManager.receivedPacketManagers[applicationData]
		ack.recordPacketReceived(&packetHeader{packetNumber: 8}, now)
		ack.ackTimeout = now
		s.alarms.deadlines[sendSlot] = now
		if !sendFirst {
			ack.ackTimeout = now.Add(-time.Microsecond)
		}
		s.alarms.deadlines[ackSlot] = ack.ackTimeout
		s.writer = writer
		s.setTestTime(now)
		s.alarms.fireAlarms()
		if s.err != nil || len(writer.pending) != 1 || !ack.ackTimeout.IsZero() || !s.alarms.deadlines[sendSlot].IsZero() {
			t.Fatal("alarm dispatch", s.err, len(writer.pending), ack.ackTimeout, s.alarms.deadlines[sendSlot])
		}
		_, frames := readApplicationFrames(t, s, <-writer.pending)
		if len(frames) == 0 || frames[0].typ != frameAck || (st.sendBuffer.streamBytesWritten != 0) != sendFirst {
			t.Fatal("expected only the earlier ACK to suppress the send while blocked", sendFirst, frames)
		}
		ack.recordPacketReceived(&packetHeader{packetNumber: 9}, now)
		ack.ackTimeout, s.alarms.deadlines[ackSlot] = now, now
		s.alarms.fireAlarms()
		if s.err != nil || len(writer.pending) != 0 || ack.ackTimeout.IsZero() || !s.alarms.deadlines[ackSlot].IsZero() {
			t.Fatal("pending ACK consumed with writer blocked", s.err)
		}
		writer.onWriteComplete(datagramWrite{n: len(writer.packet)})
		s.writeIfNotBlocked()
		if s.err != nil || len(writer.pending) != 1 || !ack.ackTimeout.IsZero() {
			t.Fatal("pending ACK not released", s.err)
		}
	}
}

func TestPathResponseRespectsScheduledSend(t *testing.T) {
	s := activeTestSession(t)
	w := &chromiumPacketWriter{pending: make(chan []byte, 2)}
	st := s.createStream(0)
	st.WriteOrBufferData([]byte("waiting"), false)
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	s.writer = w
	// The pacer scheduled the STREAM before this read callback. Its
	// deadline has passed, but OnSendAlarm has not run yet.

	now := s.stats.start.Add(time.Millisecond)
	s.alarms.deadlines[sendSlot] = now.Add(-time.Microsecond)
	pkt := peerPacket(t, s, 1, pathChallengeFrame{dataBuffer: pathFrameBuffer([]byte("12345678"))}.quicFrame())
	s.setTestTime(now)
	s.processUDPPacket(s.reader, pkt, now)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if len(w.pending) != 1 {
		t.Fatal("missing path response")
	}
	_, frames := readApplicationFrames(t, s, <-w.pending)
	if len(frames) != 2 || frames[0].typ != framePadding || frames[1].typ != framePathResponse ||
		st.sendBuffer.streamBytesWritten != 0 || s.alarms.deadlines[sendSlot].IsZero() {
		t.Fatalf("read callback ran the send alarm early: %+v", frames)
	}
	s.setTestTime(now)
	s.alarms.fireAlarms()
	if s.err != nil || !s.alarms.deadlines[sendSlot].IsZero() || len(w.pending) != 0 {
		t.Fatal("send alarm should wait for writer", s.err)
	}
	w.onWriteComplete(datagramWrite{n: len(w.packet)})
	s.writeIfNotBlocked()
	if s.err != nil || len(w.pending) != 1 {
		t.Fatal("missing queued stream", s.err)
	}
	_, frames = readApplicationFrames(t, s, <-w.pending)
	if len(frames) == 0 || frames[len(frames)-1].typ != frameStream || string(frames[len(frames)-1].streamFrame.dataBuffer) != "waiting" {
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
		if code, _, dup := m.onNewConnectionIDFrame(f); dup || code != qNoError {
			t.Fatal(dup, code)
		}
	}
	send(1, 1, "one")
	if !m.retireConnectionIDAlarm.isSet() || s.packetCreator.serverConnectionID != "old" || s.nextAlarm(time.Time{}) != m.retireConnectionIDAlarm.deadline {
		t.Fatal("rotation occurred inside frame parsing")
	}
	s.peerIssuedCIDManager.retireConnectionIDAlarm.fire()
	if s.packetCreator.serverConnectionID != "one" || s.defaultPath.statelessResetToken[0] != 1 || s.stats.numRetireConnectionIDSent != 1 {
		t.Fatal("new default path was not installed on alarm")
	}
	send(3, 3, "three")
	due := m.retireConnectionIDAlarm.deadline
	send(2, 0, "delayed")
	if due.IsZero() || m.retireConnectionIDAlarm.deadline != due || len(m.toBeRetiredConnectionIDData) != 2 || s.packetCreator.serverConnectionID != "one" || s.defaultPath.statelessResetToken[0] != 1 {
		t.Fatal("out-of-order ID rescheduled the alarm or overwrote the current path token")
	}
	s.peerIssuedCIDManager.retireConnectionIDAlarm.fire()
	if m.retireConnectionIDAlarm.isSet() || s.packetCreator.serverConnectionID != "three" || s.defaultPath.statelessResetToken[0] != 3 || s.stats.numRetireConnectionIDSent != 3 {
		t.Fatal("rotation did not consume both queued sequence numbers")
	}
	send(4, 0, "four")
	if m.consumeOneUnusedConnectionID() == nil {
		t.Fatal("unused CID")
	}
	s.retirePeerIssuedConnectionIDsNoLongerOnPath()
	if len(m.activeConnectionIDData) != 1 || m.activeConnectionIDData[0].connectionID != "three" || len(m.toBeRetiredConnectionIDData) != 1 || m.toBeRetiredConnectionIDData[0].sequenceNumber != 4 || !m.retireConnectionIDAlarm.isSet() {
		t.Fatal("unreferenced active ID remained on the path")
	}
	s.peerIssuedCIDManager.retireConnectionIDAlarm.fire()
	if s.packetCreator.serverConnectionID != "three" || s.stats.numRetireConnectionIDSent != 4 {
		t.Fatal("retiring another path changed the current path")
	}
}
