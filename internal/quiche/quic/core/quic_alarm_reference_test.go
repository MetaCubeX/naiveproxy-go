package core

import (
	"fmt"
	"math/rand"
	"strconv"
	"testing"
)

func TestConnectionTimeouts(t *testing.T) {
	var rc referenceCases
	r := rand.New(rand.NewSource(2485))
	m := newTestSentPacketManager(nil, &quicConnectionStats{})
	for i := 0; i < 2048; i++ {
		cached := int64(1 + r.Intn(2_000_000))
		smoothed := r.Int63n(1_000_000)
		dev := r.Int63n(90000)
		if i%3 == 0 {
			smoothed = 0
			dev = 0
		}
		if i%7 == 0 {
			cached = 1
		}
		if i%5 == 0 {
			dev = r.Int63n(1000)
		}
		delay := r.Int63n(16384) * 1000
		count := r.Intn(9)
		multiple := r.Intn(2)
		m.setInitialRTT(microseconds(cached))
		m.rttStats.smoothedRTT = microseconds(smoothed)
		m.rttStats.meanDeviation = microseconds(dev)
		m.consecutivePTOCount = uint(count)
		m.peerMaxAckDelay = microseconds(delay)
		m.unackedPackets.bytesInFlight = 500 + uint64(multiple)*1500
		rc.check(fmt.Sprintf("Y %d %d %d %d %d %d", cached, smoothed, dev, delay, count, multiple), m.rttStats.initialRTT.Microseconds(), m.probeTimeoutDelay(initialData).Microseconds(), m.ptoDelay().Microseconds(), m.getPathDegradingDelay().Microseconds(), m.getNetworkBlackholeDelay(5).Microseconds())
	}
	rc.run(t, "5f675d389c41109860b277d281abdec4e97727a1f6871a259f03430fcc298806")
}

func TestConnectionIDManager(t *testing.T) {
	var rc referenceCases
	r := rand.New(rand.NewSource(1937))
	s := Session{}
	s.visitor = &s
	s.sentPacketManager = newTestSentPacketManager(&s, &s.stats)
	s.initTestAlarms()
	m := &s.peerIssuedCIDManager
	var next, limit uint64
	reset := true
	for i := 0; i < 4096; i++ {
		var start uint64
		if reset {
			limit = uint64(2 + r.Intn(8))
			start = limit
			*m = peerIssuedConnectionIDManager{}
			m.initialize("0", uint(limit), s.clock, testAlarmFactory(), s.onPeerIssuedConnectionIDRetired)
			s.defaultPath.serverConnectionID = "0"
			s.packetCreator.serverConnectionID = "0"
			next = 1
			reset = false
		}
		seq := next
		prior := uint64(0)
		if seq >= limit {
			prior = seq - limit + 1
		}
		value := seq
		switch r.Intn(12) {
		case 0:
			seq = uint64(r.Intn(int(seq)))
			prior = 0
		case 1:
			prior = 0
		case 2:
			prior = seq
		case 3:
			value = 0
		case 4, 5:
			seq += 3
			value = seq
			prior = seq - 1
		}
		flush := r.Intn(3) != 0
		frame := newConnectionIDFrame{connectionID: connectionID(strconv.FormatUint(value, 10)), sequenceNumber: seq, retirePriorTo: prior}
		code, _, duplicate := m.onNewConnectionIDFrame(frame)
		if code != qNoError {
			reset = true
		}
		var retired uint64
		if flush && code == qNoError && m.retireConnectionIDAlarm.isSet() {
			s.controlFrameManager = newControlFrameManager(&s)
			s.peerIssuedCIDManager.retireConnectionIDAlarm.fire()
			for _, f := range s.controlFrameManager.testFrames() {
				retired = retired*257 + f.retireConnectionIDFrame.sequenceNumber + 1
			}
		}
		active := ^uint64(0)
		if len(m.activeConnectionIDData) != 0 {
			active = m.activeConnectionIDData[0].sequenceNumber
		}
		rc.check(fmt.Sprintf("J %d %d %d %d %d", start, seq, prior, value, bit(flush)), uint32(code), bit(duplicate), active, len(m.unusedConnectionIDData), len(m.toBeRetiredConnectionIDData), len(m.recentNewConnectionIDSequenceNumbers), retired)
		next++
	}
	rc.run(t, "1626d90a87b4b7d25061295390443f539df944d5334d2f066403acc238a016da")
}
