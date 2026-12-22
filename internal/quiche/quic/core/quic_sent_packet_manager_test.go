package core

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

func newTestSentPacketManager(notify sessionNotifier, stats *quicConnectionStats) *sentPacketManager {
	m := newSentPacketManager(chromiumClock, stats)
	m.unackedPackets.setSessionNotifier(notify)
	return m
}

type packetTestNotifier struct {
	lost, probes, acked int
}

func (n *packetTestNotifier) isFrameOutstanding(quicFrame) bool { return true }
func (n *packetTestNotifier) onFrameLost(quicFrame)             { n.lost++ }
func (n *packetTestNotifier) retransmitFrames(frames []quicFrame, _ transmissionType) bool {
	n.probes += len(frames)
	return true
}

func (n *packetTestNotifier) onFrameAcked(quicFrame, time.Duration, time.Time, bool) bool {
	n.acked++
	return true
}

// Replay a complete frame for the sent manager reference fixture.
func (m *sentPacketManager) sendTestPacket(number uint64, level encryptionLevel, sentTime time.Time, length int, frames []quicFrame, retransmission bool) {
	packet := newSerializedPacket(number, 1, make([]byte, length), false)
	packet.encryptionLevel = level
	if retransmission {
		packet.transmissionType = lossRetransmission
	}
	for _, f := range frames {
		if f.ackFrame != nil {
			packet.hasAck = true
			packet.largestAcked = largestAcked(f.ackFrame)
		}
		if isRetransmittableFrame(f.typ) {
			if f.typ == frameCrypto {
				crypto := *f.cryptoFrame
				crypto.level = level
				f.cryptoFrame = &crypto
			}
			packet.retransmittableFrames = append(packet.retransmittableFrames, f)
		}
	}
	m.onPacketSent(&packet, sentTime, isRetransmittable(&packet), true)
}

// A manager-only reference driver supplies the duplicate-ACK filter
// normally owned by QuicConnection.
type sentPacketTestPeer struct {
	*sentPacketManager
	largestSeenPacketsWithAck [spaceCount]uint64
}

func newSentPacketTestPeer(notify sessionNotifier) *sentPacketTestPeer {
	p := &sentPacketTestPeer{sentPacketManager: newTestSentPacketManager(notify, &quicConnectionStats{})}
	for i := range p.largestSeenPacketsWithAck {
		p.largestSeenPacketsWithAck[i] = noPacketNumber
	}
	return p
}

func (m *sentPacketTestPeer) onAckFrame(space packetNumberSpace, packetNumber uint64, frame *ackFrame, ackReceiveTime time.Time) (bool, error) {
	if m.largestSeenPacketsWithAck[space] != noPacketNumber && packetNumber <= m.largestSeenPacketsWithAck[space] {
		return false, nil
	}
	largestAcked := largestAcked(frame)
	if m.unackedPackets.largestSentPacket == noPacketNumber || largestAcked > m.unackedPackets.largestSentPacket {
		return false, newConnectionCloseFrame(qInvalidAckData, 0, "Largest observed too high.", fAck)
	}
	m.onAckFrameStart(largestAcked, frame.ackDelayTime, ackReceiveTime)
	for i := len(frame.packets) - 1; i >= 0; i-- {
		m.onAckRange(frame.packets[i].lo, frame.packets[i].hi)
	}
	result := m.onAckFrameEnd(ackReceiveTime, getEncryptionLevelToSendAckOfSpace(space), frame.ecnCounters)
	if result != packetsNewlyAcked && result != noPacketsNewlyAcked {
		return false, newConnectionCloseFrame(qInvalidAckData, 0, "Error occurs when visitor finishes processing the ACK frame.", fAck)
	}
	m.largestSeenPacketsWithAck[space] = packetNumber
	return result == packetsNewlyAcked, nil
}

func TestSentPacketManager(t *testing.T) {
	var rc referenceCases
	var notify packetTestNotifier
	m := newSentPacketTestPeer(&notify)
	now := int64(5000)
	event := func(typ int, l encryptionLevel, n, b, delay uint64) {
		t.Helper()
		now += 100
		current := time.UnixMicro(now)
		m.clock = mockClock{current}
		switch typ {
		case 0, 1:
			var frames []quicFrame
			if typ == 1 {
				frames = []quicFrame{pingFrame{controlFrameID: uint32(n)}.quicFrame()}
			}
			m.sendTestPacket(n, l, current, int(b), frames, false)
		case 2:
			if _, err := m.onAckFrame(getPacketNumberSpace(l), uint64(now), &ackFrame{largestAcked: n, packets: packetNumberQueue{{b, n + 1}}, ackDelayTime: microseconds(int64(delay))}, current); err != nil {
				t.Fatal(err)
			}
		case 3:
			m.onRetransmissionTimeout()
			m.maybeSendProbePacket()
		case 4:
			m.neuterUnencryptedPackets()
		case 5:
			m.setHandshakeConfirmed()
		case 6:
			m.markInitialPacketsForRetransmission()
		}
		timeout := int64(0)
		if x := m.getRetransmissionTime(); !x.IsZero() {
			timeout = x.UnixMicro()
		}
		wait := m.timeUntilSend(current).Microseconds()
		if m.timeUntilSend(current) == infiniteDuration {
			wait = -1
		}
		rc.check(fmt.Sprint("M ", now, " ", typ, " ", int(l), " ", n, " ", b, " ", delay), m.unackedPackets.leastUnacked, m.unackedPackets.bytesInFlight, m.rttStats.smoothedRTT.Microseconds(), m.sendAlgorithm.congestionWindow, timeout, wait, m.ptoDelay().Microseconds())
	}
	event(1, initial, 1, 1350, 0)
	event(1, initial, 2, 1350, 0)
	now += 20000
	event(6, initial, 0, 0, 0) // retry
	event(1, initial, 3, 1350, 0)
	event(1, initial, 4, 1350, 0)
	now += 50000
	event(2, initial, 4, 3, 0)
	event(1, handshake, 5, 1200, 0)
	event(4, initial, 0, 0, 0)
	event(1, application, 6, 710, 0)
	now += 150000
	event(3, handshake, 0, 0, 0)
	event(1, handshake, 8, 1200, 0)
	now += 48000
	event(2, handshake, 8, 8, 1000)
	event(5, handshake, 0, 0, 0)
	event(2, application, 6, 6, 5100)
	if notify.probes != 1 || notify.lost != 3 {
		t.Fatalf("probes %d, lost %d", notify.probes, notify.lost)
	}

	rnd := rand.New(rand.NewSource(919))
	n := uint64(8)
	for i := 0; i < 120; i++ {
		start := n + 1
		count := uint64(5 + rnd.Intn(37))
		for j := uint64(0); j < count; j++ {
			n++
			if j == 0 || rnd.Intn(10) > 0 {
				event(1, application, n, 1100+uint64(rnd.Intn(250)), 0)
			} else {
				event(0, application, n, 50, 0)
			}
			now += rnd.Int63n(1000)
		}
		now += 40000 + rnd.Int63n(12000)
		event(2, application, n, n-uint64(rnd.Intn(3)), uint64(rnd.Intn(5000)))
		if i%3 == 0 {
			now += 80000
			event(3, application, 0, 0, 0)
		}
		event(2, application, n, start, uint64(rnd.Intn(60000)))
	}
	rc.run(t, "fd1f5da9a8f119315b973eccf165153a4cc8750b674ceca3c18e432e43c38d36")
}

func TestAckFeedbackCopied(t *testing.T) {
	var notify packetTestNotifier
	m := newSentPacketTestPeer(&notify)
	at := time.Unix(123, 0)
	m.sendTestPacket(1, application, at, 1200, []quicFrame{pingFrame{}.quicFrame()}, false)
	counters := &ecnCounts{ect0: 2, ect1: 1, ce: 3}
	frame := ackFrame{largestAcked: 1, packets: packetNumberQueue{{1, 2}}, ecnCounters: counters}
	if _, err := m.onAckFrame(applicationData, 7, &frame, at.Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	counters.ce = 17
	if got := m.lastAckFrame.ecnCounters; got == nil || got.ce != 3 {
		t.Fatal("ACK retained borrowed ECN counters", got)
	}
	frame.ecnCounters = nil
	if _, err := m.onAckFrame(applicationData, 8, &frame, at.Add(2*time.Millisecond)); err != nil || m.lastAckFrame.ecnCounters != nil {
		t.Fatal("plain ACK did not clear ECN counters", err)
	}
}

func TestAckValidation(t *testing.T) {
	at := time.Unix(123, 0)
	for _, tc := range []struct {
		space  packetNumberSpace
		number uint64
		valid  bool
	}{
		{initialData, 4, false},
		{handshakeData, 1, false},
		{initialData, 2, false},
		{handshakeData, 3, true},
		{initialData, 1, true},
	} {
		// An invalid ACK is a connection error. No further ACK is processed
		// with a partially applied frame.
		var notify packetTestNotifier
		m := newSentPacketTestPeer(&notify)
		send := func(n uint64, l encryptionLevel) {
			t.Helper()
			m.sendTestPacket(n, l, at, 1200, []quicFrame{cryptoFrame{dataLength: 1, dataBuffer: []byte{1}}.quicFrame()}, false)
		}
		send(1, initial)
		send(3, handshake)
		n := tc.number
		_, err := m.onAckFrame(tc.space, 10+n, &ackFrame{largestAcked: n, packets: packetNumberQueue{{n, n + 1}}}, at.Add(time.Millisecond))
		if (err == nil) != tc.valid {
			t.Fatalf("space %d packet %d err %v", tc.space, n, err)
		}
	}
}

func TestRepeatedAckRangesAndSpuriousLoss(t *testing.T) {
	var notify packetTestNotifier
	m := newSentPacketTestPeer(&notify)
	m.handshakeFinished = true
	at := time.Unix(1000, 0)
	for n := uint64(1); n <= 8; n++ {
		m.sendTestPacket(n, application, at, 1200, []quicFrame{pingFrame{controlFrameID: uint32(n)}.quicFrame()}, false)
	}
	ack := func(pn uint64, ranges intervalSet, want bool) {
		t.Helper()
		got, err := m.onAckFrame(applicationData, pn, &ackFrame{largestAcked: packetNumberQueue(ranges).max(), packets: packetNumberQueue(ranges)}, at.Add(20*time.Millisecond))
		if err != nil || got != want {
			t.Fatalf("ACK %d %v newly %v, want %v: %v", pn, ranges, got, want, err)
		}
	}
	ranges := intervalSet{{2, 4}, {5, 7}, {8, 9}}
	ack(1, ranges, true)
	if notify.acked != 5 || notify.lost != 2 || len(m.lastAckFrame.packets) != 3 ||
		m.unackedPackets.bytesInFlight != 1200 || m.unackedPackets.leastUnacked != 1 || !m.lossAlgorithm.getLossTimeout().Equal(at.Add(25*time.Millisecond)) {
		t.Fatalf("ACKs %d losses %d intervals %v flight %d least %d timeout %s", notify.acked, notify.lost, m.lastAckFrame.packets, m.unackedPackets.bytesInFlight, m.unackedPackets.leastUnacked, m.lossAlgorithm.getLossTimeout().Sub(at))
	}
	if !m.lossAlgorithm.reorderHappened || m.stats.sentPacketsMaxSequenceReordering != 7 || m.stats.packetsLost != 2 ||
		m.stats.totalLossDetectionResponseTime != 2 || m.stats.slowstartPacketsSent != 8 ||
		m.stats.slowstartPacketsLost != 2 || m.stats.slowstartBytesLost != 1200 || m.stats.tcpLossEvents != 1 {
		t.Fatalf("loss and cutback statistics %+v", m.stats)
	}
	ack(2, ranges, false)
	if notify.acked != 5 || notify.lost != 2 {
		t.Fatal("repeated ACK delivered notifications twice")
	}
	ack(3, intervalSet{{1, 9}}, true)
	if notify.acked != 8 || notify.lost != 2 || m.unackedPackets.leastUnacked != 9 || len(m.lastAckFrame.packets) != 0 || !m.lossAlgorithm.getLossTimeout().IsZero() {
		t.Fatal("ACK did not fill all remaining gaps")
	}
	if m.stats.packetSpuriouslyDetectedLost != 2 {
		t.Fatalf("spurious loss count %d", m.stats.packetSpuriouslyDetectedLost)
	}
	if m.lossAlgorithm.generalLossAlgorithms[applicationData].reorderingThreshold != 8 || m.lossAlgorithm.generalLossAlgorithms[handshakeData].reorderingThreshold != 3 {
		t.Fatal("spurious loss threshold changed in wrong number space")
	}
	ack(4, intervalSet{{1, 9}}, false)
	ack(1, intervalSet{{9, 10}}, false)
}

func TestAckRangeBoundedByLocalWindow(t *testing.T) {
	var notify packetTestNotifier
	m := newSentPacketTestPeer(&notify)
	at := time.Unix(1000, 0)
	const number = maxVarInt - 1
	m.unackedPackets.leastUnacked = number
	m.unackedPackets.largestSentPacket = number - 1
	m.sendTestPacket(number, application, at, 1200, []quicFrame{pingFrame{}.quicFrame()}, false)
	got, err := m.onAckFrame(applicationData, 1, &ackFrame{largestAcked: number, packets: packetNumberQueue{{1, number + 1}}}, at.Add(time.Millisecond))
	if err != nil || !got || notify.acked != 1 || m.unackedPackets.leastUnacked != number+1 || cap(m.packetsAcked) > 8 {
		t.Fatalf("ACK range extends before window, newly %v err %v ACKs %d least %d capacity %d", got, err, notify.acked, m.unackedPackets.leastUnacked, cap(m.packetsAcked))
	}
}

func TestInitialAndZeroRTTRetransmission(t *testing.T) {
	var notify packetTestNotifier
	m := newTestSentPacketManager(&notify, &quicConnectionStats{})
	at := time.Unix(1000, 0)
	for i, level := range []encryptionLevel{initial, earlyData, handshake, application} {
		m.sendTestPacket(uint64(i+1), level, at, 800, []quicFrame{pingFrame{}.quicFrame()}, false)
	}
	m.markInitialPacketsForRetransmission()
	if m.unackedPackets.getTransmissionInfo(1).state != unackable || m.unackedPackets.getTransmissionInfo(2).state != outstanding || notify.lost != 1 {
		t.Fatal("Retry affected 0-RTT packets")
	}
	m.markZeroRTTPacketsForRetransmission()
	if m.unackedPackets.getTransmissionInfo(2).state != unackable || m.unackedPackets.getTransmissionInfo(4).state != outstanding ||
		m.unackedPackets.bytesInFlightPerPacketNumberSpace[applicationData] != 800 || m.unackedPackets.packetsInFlight != 2 || notify.lost != 2 {
		t.Fatal("0-RTT rejection affected 1-RTT packets")
	}
	m.onAckFrameStart(2, 35*time.Millisecond, at.Add(time.Millisecond))
	m.onAckRange(2, 3)
	if result := m.onAckFrameEnd(at.Add(time.Millisecond), application, nil); result != unackablePacketsAcked {
		t.Fatalf("received ACK for rejected early data, got %d", result)
	}
	if m.lastAckFrame.ackDelayTime != 35*time.Millisecond {
		t.Fatal("handshake ACK delay clipped")
	}
	m = newTestSentPacketManager(&notify, &quicConnectionStats{})
	m.sendTestPacket(4, application, at, 800, []quicFrame{pingFrame{}.quicFrame()}, false)
	m.setHandshakeConfirmed()
	m.onAckFrameStart(4, 35*time.Millisecond, at.Add(50*time.Millisecond))
	if m.lastAckFrame.ackDelayTime != defaultPeerDelayedAckTime {
		t.Fatal("post-handshake ACK delay not clipped")
	}
}

func TestLossResetAndProbeSpace(t *testing.T) {
	var notify packetTestNotifier
	m := newTestSentPacketManager(&notify, &quicConnectionStats{})
	at := time.Unix(1000, 0)
	if m.lossAlgorithm.generalLossAlgorithms[initialData].leastInFlight != firstSendingPacketNumber || m.lossAlgorithm.generalLossAlgorithms[handshakeData].leastInFlight != firstSendingPacketNumber {
		t.Fatal("new algorithm did not start at the first packet")
	}
	m.lossAlgorithm.generalLossAlgorithms[initialData].lossDetectionTimeout = at
	m.lossAlgorithm.generalLossAlgorithms[handshakeData].lossDetectionTimeout = at.Add(time.Millisecond)
	m.lossAlgorithm.generalLossAlgorithms[initialData].reorderingThreshold = 7
	m.neuterUnencryptedPackets()
	if m.lossAlgorithm.generalLossAlgorithms[initialData].leastInFlight != noPacketNumber || m.lossAlgorithm.generalLossAlgorithms[initialData].reorderingThreshold != 7 ||
		m.lossAlgorithm.getLossTimeout() != at.Add(time.Millisecond) {
		t.Fatal("discarding Initial keys reset the wrong loss state")
	}
	m.lossAlgorithm.resetLossDetection(handshakeData)
	m.sendTestPacket(1, application, at, 1200, []quicFrame{pingFrame{}.quicFrame()}, false)
	if space, sent := m.getEarliestPacketSentTimeForPTO(); space != spaceCount || !sent.IsZero() {
		t.Fatal("armed application PTO before handshake confirmation")
	}
	m.setHandshakeConfirmed()
	if space, sent := m.getEarliestPacketSentTimeForPTO(); space != applicationData || sent != at {
		t.Fatal("application PTO missing after handshake confirmation")
	}
	m.clock = mockClock{at.Add(300 * time.Millisecond)}
	if m.onRetransmissionTimeout() != ptoMode {
		t.Fatal("expected PTO alarm")
	}
	m.maybeSendProbePacket()
	if info := m.unackedPackets.getTransmissionInfo(1); notify.probes != 1 || getPacketNumberSpace(info.encryptionLevel) != applicationData || info.state != ptoRetransmitted {
		t.Fatal("wrong probe space")
	}
}

func TestSustainedBandwidthRecorder(t *testing.T) {
	var r sustainedBandwidthRecorder
	srtt := 50 * time.Millisecond
	start := time.Unix(1001, 0)
	record := func(dt time.Duration, b bandwidth, wall int64, recovery, slow bool) {
		r.recordEstimate(recovery, slow, b, start.Add(dt), time.Unix(wall, 123456), srtt)
	}
	record(0, 5, 91, false, true)
	if r.hasEstimate || !r.isRecording || r.startTime != start || r.maxBandwidthEstimate != 0 {
		t.Fatal("recorded before the second sample", r)
	}
	record(3*srtt-time.Microsecond, 4, 92, false, true)
	if r.hasEstimate || r.maxBandwidthEstimate != 4 || r.maxBandwidthTimestamp != 92 {
		t.Fatal("bad early maximum", r)
	}
	record(3*srtt, 3, 93, false, true)
	if !r.hasEstimate || r.bandwidthEstimate != 3 || !r.bandwidthEstimateRecordedDuringSlowStart || r.maxBandwidthTimestamp != 92 {
		t.Fatal("sustained estimate at three RTTs", r)
	}
	record(4*srtt, 9, 94, true, false)
	if r.isRecording || r.bandwidthEstimate != 3 || !r.hasEstimate || r.maxBandwidthEstimate != 4 {
		t.Fatal("recovery changed estimates", r)
	}
	record(5*srtt, 8, 95, false, false)
	record(7*srtt, 4, 96, false, false)
	if r.bandwidthEstimate != 3 || r.maxBandwidthTimestamp != 92 {
		t.Fatal("restart or equal maxima changed estimates", r)
	}
	record(8*srtt, 6, 97, false, false)
	if r.bandwidthEstimate != 6 || r.bandwidthEstimateRecordedDuringSlowStart || r.maxBandwidthEstimate != 6 || r.maxBandwidthTimestamp != 97 {
		t.Fatal("post-recovery estimate", r)
	}
}

func TestAckUpdatesPerSpaceAndMTU(t *testing.T) {
	s := activeTestSession(t)
	m := s.sentPacketManager
	s.config().maxUDPPayloadSize.setReceivedValue(1200)
	s.setFromConfig(s.config())
	if s.err != nil {
		t.Fatal(s.err)
	}
	for i, tc := range []struct {
		level encryptionLevel
		known uint64
		size  int
	}{{handshake, 21, 1230}, {application, 13, 1250}, {application, 7, 1200}} {
		n := uint64(i + 1)
		ack := &ackFrame{largestAcked: tc.known, packets: packetNumberQueue{{tc.known, tc.known + 1}}}
		m.sendTestPacket(n, tc.level, s.stats.start, tc.size, []quicFrame{ack.quicFrame(), pingFrame{}.quicFrame()}, false)
		received := s.stats.start.Add(time.Millisecond)
		m.onAckFrameStart(n, 0, received)
		m.onAckRange(n, n+1)
		if got := m.onAckFrameEnd(received, tc.level, nil); got != packetsNewlyAcked {
			t.Fatalf("ack %d result %d", n, got)
		}
	}
	if !m.lossAlgorithm.minRTTAvailable || !m.sustainedBandwidthRecorder.isRecording || m.sustainedBandwidthRecorder.hasEstimate {
		t.Fatal("missing min RTT or premature sustained estimate")
	}
	if m.largestPacketPeerKnowsIsAcked != 21 || m.getLargestPacketPeerKnowsIsAcked(handshake) != 21 || m.getLargestPacketPeerKnowsIsAcked(application) != 13 || m.getLargestPacketPeerKnowsIsAcked(initial) != noPacketNumber {
		t.Fatal("incorrect largest ACK known to the peer", m.largestPacketPeerKnowsIsAcked, m.largestPacketsPeerKnowsIsAcked)
	}
	if m.largestMTUAcked != 1250 || s.previousValidatedMTU != 1200 || s.longTermMTU != 1250 || s.MaxPacketLength() != 1200 {
		t.Fatal("peer's smaller transport limit must survive ACK of older, larger packets", m.largestMTUAcked, s.previousValidatedMTU, s.longTermMTU, s.MaxPacketLength())
	}
}
