package core

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

func updateRTTCase(rc *referenceCases, r *rttStats, d, delay int64) {
	ok := r.updateRTT(microseconds(d), microseconds(delay), time.UnixMicro(1000))
	rc.check(fmt.Sprint("T ", d, " ", delay), bit(ok), r.minRTT.Microseconds(), r.latestRTT.Microseconds(), r.smoothedRTT.Microseconds(), r.previousSRTT.Microseconds(), r.meanDeviation.Microseconds())
}

func TestRTT(t *testing.T) {
	var rc referenceCases
	r := newRTTStats()
	rnd := rand.New(rand.NewSource(41))
	for _, us := range []int64{0, -1, 209, 1500, 1024, 1109, 5000, 1200, 1000, 1, 45000000} {
		for _, ack := range []int64{0, 10, 1000, 25000, 7000000} {
			updateRTTCase(&rc, &r, us, ack)
		}
	}
	for i := 0; i < 1024; i++ {
		updateRTTCase(&rc, &r, rnd.Int63n(2500000), rnd.Int63n(30000))
	}
	rc.run(t, "01f5192e0d008ed239fdf02fc92fc6107ebe06f58a9232c1e78add3a0299dcf5")
}

func TestReceivedPacketManager(t *testing.T) {
	var rc referenceCases
	r := newRTTStats()
	updateRTTCase(&rc, &r, 34986, 25)
	rnd := rand.New(rand.NewSource(470))
	m := newReceivedPacketManager(&quicConnectionStats{})
	m.maxAckRanges = maxAckRanges
	var least uint64 = noPacketNumber
	now := int64(5000)
	for n := uint64(1); n <= 4096; n++ {
		now += rnd.Int63n(1250)
		t0 := time.UnixMicro(now)
		receipt := t0.Add(-microseconds(rnd.Int63n(5000) - 2000))
		eliciting := rnd.Intn(6) != 0
		reset := expired(m.ackTimeout, t0) || rnd.Intn(9) == 0
		if reset {
			m.resetAckStates()
		}
		if n >= 128 && n < 2000 && n%47 == 0 {
			least = n - 50
		}
		m.dontWaitForPacketsBefore(least)
		pn := n
		if n > 25 && n < 3000 && rnd.Intn(5) == 0 {
			pn -= uint64(rnd.Intn(25))
		}
		if n >= 3000 {
			pn *= 2
		}
		awaited := m.isAwaitingPacket(pn)
		if awaited {
			m.recordPacketReceived(&packetHeader{packetNumber: pn}, receipt)
			m.maybeUpdateAckTimeout(eliciting, pn, receipt, t0, &r)
		}
		m.getUpdatedAckFrame(t0)
		timeout := int64(0)
		if !m.ackTimeout.IsZero() {
			timeout = m.ackTimeout.UnixMicro()
		}
		rc.check(fmt.Sprint("A ", pn, " ", receipt.UnixMicro(), " ", now, " ", bit(eliciting), " ", bit(reset), " ", least),
			bit(awaited), bit(m.ackFrameUpdated), m.ackFrame.largestAcked, timeout, len(m.ackFrame.packets), m.ackFrame.ackDelayTime.Microseconds(), m.ackFrequency)
	}
	rc.run(t, "8d9fca4d997b479785ef3a15a02648001113ae09ea643282b5773bcbd9600dc3")
}

func TestCubicSender(t *testing.T) {
	var rc referenceCases
	r := newRTTStats()
	updateRTTCase(&rc, &r, 180001, 0)
	s := newTCPCubicSenderBytes(&r, &quicConnectionStats{})
	p := newPacingSender()
	p.sender = &s
	rnd := rand.New(rand.NewSource(601))
	now := int64(10500)
	event := func(typ int, pn, bytes, prior uint64) {
		t0 := time.UnixMicro(now)
		switch typ {
		case 0, 1:
			p.onPacketSent(t0, prior, pn, bytes, typ == 1)
		case 2:
			p.onCongestionEvent(true, prior, t0, []ackedPacket{{packetNumber: pn, bytesAcked: uint16(bytes)}}, nil)
		case 3:
			p.onCongestionEvent(false, prior, t0, nil, []lostPacket{{pn, uint16(bytes)}})
		case 4:
			p.onApplicationLimited()
		}
		wait := p.timeUntilSend(t0, prior).Microseconds()
		if p.timeUntilSend(t0, prior) == infiniteDuration {
			wait = -1
		}
		rc.check(fmt.Sprint("S ", now, " ", typ, " ", pn, " ", bytes, " ", prior), s.congestionWindow, s.slowstartThreshold, bit(s.inSlowStart()), bit(s.inRecovery()), bit(s.canSend(prior)), s.pacingRate(prior), wait)
	}
	var pn uint64
	for round := 0; round < 96; round++ {
		start := pn + 1
		var prior uint64
		var bytes []uint64
		for i := 0; i < 128 && s.canSend(prior); i++ {
			now += rnd.Int63n(400)
			pn++
			if i != 0 && rnd.Intn(12) == 0 {
				event(0, pn, 70, prior)
				pn++
			}
			n := uint64(1170 + rnd.Intn(190))
			bytes = append(bytes, n)
			event(1, pn, n, prior)
			prior += n
			if i == 36 && round%3 == 0 {
				event(4, pn, 0, prior)
				break
			}
		}
		now += 150000
		updateRTTCase(&rc, &r, 180000+int64(round*1500), 1000)
		for _, n := range bytes {
			now += rnd.Int63n(1000)
			if round >= 3 && rnd.Intn(60) == 0 {
				event(3, start, n, prior)
			} else {
				event(2, start, n, prior)
			}
			prior -= n
			start++
		}
	}
	rc.run(t, "bae5fa40ee140da79791d3c635d0d7fb9260a7ccbe127ad1c88be9c133cb4e6c")
}

func TestCubicAckBeforeEpoch(t *testing.T) {
	// A previously queued datagram can carry an earlier receive time.
	c := newCubicBytes()
	const window = 100 * defaultTCPMSS
	epoch := time.Unix(10, 0)
	c.congestionWindowAfterAck(0, window, 0, epoch)
	c.congestionWindowAfterAck(defaultTCPMSS, window, time.Millisecond, epoch.Add(-time.Second-time.Millisecond))
	// At exactly -1024 ticks the cubic term is subtracted.
	if c.lastTargetCongestionWindow != window-584 {
		t.Fatalf("Cubic target %d, want %d", c.lastTargetCongestionWindow, window-584)
	}
}

func TestRTTUsesMicrosecondTicks(t *testing.T) {
	r := newRTTStats()
	r.setInitialRTT(1200 * time.Nanosecond)
	if r.smoothedOrInitialRTT() != time.Microsecond || r.updateRTT(infiniteDuration, 0, time.Time{}) || r.updateRTT(time.Nanosecond, 0, time.Time{}) {
		t.Fatal("RTT initialization or invalid sample")
	}
	r.updateRTT(4200*time.Nanosecond, 0, time.Unix(1, 0))
	r.updateRTT(7500*time.Nanosecond, 3900*time.Nanosecond, time.Unix(2, 0))
	// QUICHE rounds both products, 3.5 and 0.5 microseconds, separately.
	if r.latestRTT != 4*time.Microsecond || r.minRTT != 4*time.Microsecond || r.smoothedOrInitialRTT() != 5*time.Microsecond {
		t.Fatalf("RTT %+v", r)
	}
}

func TestLossDetectionByNumberSpace(t *testing.T) {
	var notify packetTestNotifier
	m := newTestSentPacketManager(&notify, &quicConnectionStats{})
	sent := time.Unix(1000, 0)
	m.rttStats.latestRTT = 80 * time.Millisecond
	if detectionResponseTime(0, sent, sent.Add(time.Second)) != 1 || detectionResponseTime(time.Second, sent, sent.Add(-time.Millisecond)) != 1 {
		t.Fatal("invalid detection time")
	}
	for i, level := range []encryptionLevel{initial, handshake, initial, handshake} {
		n := uint64(i + 1)
		m.sendTestPacket(n, level, sent, 1200, []quicFrame{pingFrame{}.quicFrame()}, false)
		if n >= 3 {
			m.unackedPackets.removeFromInFlight(m.unackedPackets.getTransmissionInfo(n))
			m.unackedPackets.maybeUpdateLargestAckedOfPacketNumberSpace(getPacketNumberSpace(level), n)
		}
	}
	first := &m.lossAlgorithm.generalLossAlgorithms[initialData]
	first.initialize(handshakeData, m.lossAlgorithm)
	if first.packetNumberSpace != initialData {
		t.Fatal("loss detection switched packet number space")
	}
	m.invokeLossDetection(sent.Add(90*time.Millisecond - time.Microsecond))
	if m.stats.sentPacketsNumBorderlineTimeReorderings != 0 || m.stats.sentPacketsMaxSequenceReordering != 2 || !m.lossAlgorithm.getLossTimeout().Equal(sent.Add(100*time.Millisecond)) {
		t.Fatalf("early detection %+v", m.stats)
	}
	m.invokeLossDetection(sent.Add(90 * time.Millisecond))
	if m.stats.sentPacketsNumBorderlineTimeReorderings != 2 || m.stats.packetsLost != 0 {
		t.Fatalf("borderline detection %+v", m.stats)
	}
	m.invokeLossDetection(sent.Add(100 * time.Millisecond))
	if m.stats.packetsLost != 2 || m.stats.totalLossDetectionResponseTime != 2.5 || m.stats.sentPacketsNumBorderlineTimeReorderings != 2 || !m.lossAlgorithm.getLossTimeout().IsZero() {
		t.Fatalf("timeout detection %+v", m.stats)
	}
}

func TestRuntAndAdaptiveReorderingThresholds(t *testing.T) {
	var notify packetTestNotifier
	m := newTestSentPacketManager(&notify, &quicConnectionStats{})
	sent := time.Unix(1000, 0)
	m.rttStats.previousSRTT = 40 * time.Millisecond
	for n := uint64(1); n <= 4; n++ {
		size := 1200
		if n == 4 {
			size = 200
		}
		m.sendTestPacket(n, application, sent, size, []quicFrame{pingFrame{}.quicFrame()}, false)
	}
	m.unackedPackets.removeFromInFlight(m.unackedPackets.getTransmissionInfo(4))
	m.unackedPackets.maybeUpdateLargestAckedOfPacketNumberSpace(applicationData, 4)
	a := &m.lossAlgorithm.generalLossAlgorithms[applicationData]
	a.usePacketThresholdForRuntPackets = false
	m.invokeLossDetection(sent.Add(time.Millisecond))
	if m.stats.packetsLost != 0 {
		t.Fatal("runt ACK triggered packet threshold")
	}
	a.usePacketThresholdForRuntPackets = true
	m.invokeLossDetection(sent.Add(time.Millisecond))
	if m.stats.packetsLost != 1 {
		t.Fatal("packet threshold disabled")
	}
	a.useAdaptiveTimeThreshold = true
	a.useAdaptiveReorderingThreshold = false
	m.lossAlgorithm.spuriousLossDetected(&m.unackedPackets, &m.rttStats, sent.Add(60*time.Millisecond), 1, 4)
	if a.reorderingShift != 1 || a.reorderingThreshold != 3 {
		t.Fatalf("adaptive thresholds %+v", a)
	}
}

func TestPacingBurstAndCwndLimit(t *testing.T) {
	r := newRTTStats()
	r.updateRTT(100*time.Millisecond, 0, time.Now())
	s := newTCPCubicSenderBytes(&r, &quicConnectionStats{})
	p := newPacingSender()
	p.sender = &s
	now := time.Unix(10, 0)
	p.setBurstTokens(0)
	p.onPacketSent(now, 0, 1, 1250, true)
	if !p.pacingLimited || p.lumpyTokens != 1 || p.timeUntilSend(now, 1250) != 0 {
		t.Fatal("first packet of a lump was paced")
	}
	first := p.idealNextPacketSendTime
	p.onPacketSent(now, 1250, 2, 1250, true)
	if p.lumpyTokens != 0 || !p.idealNextPacketSendTime.After(first) || p.timeUntilSend(now, 2500) <= 0 {
		t.Fatal("second packet did not consume the last token")
	}
	p.onApplicationLimited()
	now = now.Add(time.Second)
	p.onPacketSent(now, p.sender.getCongestionWindow()-1250, 3, 1250, true)
	if p.lumpyTokens != 0 || p.pacingLimited || !p.idealNextPacketSendTime.After(now) ||
		p.timeUntilSend(now, p.sender.getCongestionWindow()) != infiniteDuration {
		t.Fatal("cwnd-limited packet was granted a burst")
	}
	p.setBurstTokens(1000)
	if p.burstTokens != initialCongestionWindow {
		t.Fatal("burst was not bounded by cwnd")
	}
	p.onCongestionEvent(false, 2500, now, nil, []lostPacket{{3, 1250}})
	if p.burstTokens != 0 {
		t.Fatal("burst survived loss")
	}
}

func TestPacingLowBandwidth(t *testing.T) {
	r := newRTTStats()
	r.updateRTT(time.Second, 0, time.Now())
	s := newTCPCubicSenderBytes(&r, &quicConnectionStats{})
	p := newPacingSender()
	p.sender = &s
	p.setBurstTokens(0)
	p.maxPacingRate = bandwidthFromKBitsPerSecond(400)
	now := time.Unix(10, 0)
	p.onPacketSent(now, 0, 1, 1250, true)
	if p.lumpyTokens != 0 || p.timeUntilSend(now, 1250) != 25*time.Millisecond {
		t.Fatal("low bandwidth lump or transfer time incorrect")
	}
	p.onPacketSent(now, 1250, 2, 64, false)
	if p.sender.largestSentPacketNumber != 1 || p.timeUntilSend(now.Add(24*time.Millisecond), 1250) != 0 {
		t.Fatal("ACK-only packet consumed pacing credit or alarm rounding incorrect")
	}
}
