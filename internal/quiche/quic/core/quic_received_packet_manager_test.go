package core

import (
	"testing"
	"time"
)

// UberReceivedPacketManager::EnableMultiplePacketNumberSpacesSupport and
// ResetAckStates retain a small ACK delay in both handshake number spaces.
func TestClientAckDelayByPacketNumberSpace(t *testing.T) {
	s := activeTestSession(t)
	now := time.Unix(300, 0)
	check := func(space packetNumberSpace, delay time.Duration) {
		t.Helper()
		m := &s.uberReceivedPacketManager.receivedPacketManagers[space]
		for n := uint64(0); n < 2; n++ {
			m.recordPacketReceived(&packetHeader{packetNumber: n}, now)
			m.maybeUpdateAckTimeout(true, n, now, now, &s.sentPacketManager.rttStats)
			if got := m.ackTimeout.Sub(now); got != delay {
				t.Fatalf("space %d packet %d delay %s, want %s", space, n, got, delay)
			}
			m.resetAckStates()
			now = now.Add(delay)
		}
	}
	check(initialData, time.Millisecond)
	check(handshakeData, time.Millisecond)
	check(applicationData, 25*time.Millisecond)
	for _, level := range []encryptionLevel{initial, handshake} {
		s.setTestTime(now)
		s.discardOldEncryptionKey(level)
		s.discardOldDecryptionKey(level)
		check(getPacketNumberSpace(level), time.Millisecond)
	}
}

func TestAckWhenMissingPacketArrives(t *testing.T) {
	m := newReceivedPacketManager(&quicConnectionStats{})
	now := time.Unix(300, 0)
	m.recordPacketReceived(&packetHeader{packetNumber: 1}, now)
	m.recordPacketReceived(&packetHeader{packetNumber: 3}, now)
	m.resetAckStates()
	m.recordPacketReceived(&packetHeader{packetNumber: 2}, now)
	r := newRTTStats()
	m.maybeUpdateAckTimeout(false, 2, now, now, &r)
	if m.hasMissingPackets() || !m.ackTimeout.Equal(now) {
		t.Fatalf("gap filled by non-eliciting packet, ranges %v timeout %v", m.ackFrame.packets, m.ackTimeout)
	}
}

func TestReceiveReorderingAndAckRangeLimit(t *testing.T) {
	var stats quicConnectionStats
	m := newUberReceivedPacketManager(&stats)
	at := time.Unix(123, 0)
	for i, pn := range []uint64{9, 5, 3, 7} {
		m.recordPacketReceived(handshake, &packetHeader{packetNumber: pn}, at.Add(time.Duration(i)*time.Millisecond))
	}
	m.enableMultiplePacketNumberSpacesSupport()
	if m.supportsMultiplePacketNumberSpaces || m.isAwaitingPacket(initial, 9) || m.isAckFrameEmpty(applicationData) {
		t.Fatal("switched spaces after first packet")
	}
	if stats.packetsReordered != 3 || stats.maxSequenceReordering != 6 || stats.maxTimeReorderingUS != 3000 {
		t.Fatalf("reordering %+v", stats)
	}
	if n := m.getUpdatedAckFrame(initialData, at).ackFrame.packets.numIntervals(); n != 4 {
		t.Fatalf("limit disabled: %d intervals", n)
	}
	m.setMaxAckRanges(2)
	if a := m.getUpdatedAckFrame(applicationData, at.Add(8*time.Millisecond)).ackFrame; a.packets.numIntervals() != 2 || a.packets.min() != 7 || a.ackDelayTime != 8*time.Millisecond {
		t.Fatalf("trimmed frame %+v", a)
	}
	m.recordPacketReceived(application, &packetHeader{packetNumber: 11}, at.Add(12*time.Millisecond))
	if a := m.getUpdatedAckFrame(applicationData, at).ackFrame; a.packets.numIntervals() != 2 || a.packets.min() != 9 || a.ackDelayTime != 0 {
		t.Fatalf("new frame %+v", a)
	}
	m.dontWaitForPacketsBefore(earlyData, 12)
	if !m.isAckFrameEmpty(initialData) || m.isAwaitingPacket(handshake, 11) {
		t.Fatal("retained obsolete packet")
	}
}

func TestEarliestAckAcrossNumberSpaces(t *testing.T) {
	m := newUberReceivedPacketManager(&quicConnectionStats{})
	m.enableMultiplePacketNumberSpacesSupport()
	m.receivedPacketManagers[initialData].localMaxAckDelay = time.Second
	m.enableMultiplePacketNumberSpacesSupport()
	if m.receivedPacketManagers[initialData].localMaxAckDelay != time.Second {
		t.Fatal("repeated initialization")
	}
	m.resetAckStates(initial)
	now := time.Unix(123, 0)
	r := newRTTStats()
	for _, level := range []encryptionLevel{application, initial, handshake} {
		m.recordPacketReceived(level, &packetHeader{packetNumber: 1}, now)
		m.maybeUpdateAckTimeout(true, level, 1, now, now, &r)
	}
	if m.getEarliestAckTimeout() != now.Add(alarmGranularity) || m.getAckTimeout(applicationData) != now.Add(25*time.Millisecond) {
		t.Fatal("wrong ACK deadline")
	}
	m.resetAckStates(initial)
	m.resetAckStates(handshake)
	if m.getEarliestAckTimeout() != now.Add(25*time.Millisecond) {
		t.Fatal("application ACK lost")
	}
	m.resetAckStates(application)
	if !m.getEarliestAckTimeout().IsZero() {
		t.Fatal("ACK still armed")
	}
}
