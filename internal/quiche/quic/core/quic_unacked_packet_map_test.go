package core

import (
	"reflect"
	"testing"
	"time"
)

type streamAckTestNotifier struct {
	packetTestNotifier
	frames []quicFrame
}

func (n *streamAckTestNotifier) onFrameAcked(f quicFrame, _ time.Duration, _ time.Time, _ bool) bool {
	n.frames = append(n.frames, f)
	return true
}

func TestAggregateStreamAcks(t *testing.T) {
	var notify streamAckTestNotifier
	m := newSentPacketTestPeer(&notify)
	now := time.Unix(500, 0)
	send := func(number uint64, level encryptionLevel, retransmission bool, frames ...quicFrame) {
		t.Helper()
		m.sendTestPacket(number, level, now, 1200, frames, retransmission)
	}
	stream := func(id uint32, offset uint64, fin bool) quicFrame {
		return streamFrame{streamID: id, offset: offset, fin: fin, dataLength: 3}.quicFrame()
	}
	send(1, earlyData, false, stream(0, 0, false))
	send(2, application, false, stream(0, 3, true), stream(4, 0, false))
	send(3, application, false, stream(4, 3, false))
	send(4, application, true, stream(4, 6, false), stream(4, 9, false))
	send(5, application, false, stream(4, 12, false), pingFrame{}.quicFrame(), stream(4, 15, false))
	send(6, application, false, stream(8, 0, false), stream(8, 6, false))

	if _, err := m.onAckFrame(applicationData, 1, &ackFrame{largestAcked: 6, packets: packetNumberQueue{{1, 7}}}, now.Add(10*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	want := []quicFrame{
		streamFrame{streamID: 0, dataLength: 6, fin: true}.quicFrame(),
		streamFrame{streamID: 4, dataLength: 6}.quicFrame(),
		streamFrame{streamID: 4, offset: 6, dataLength: 3}.quicFrame(),
		streamFrame{streamID: 4, offset: 9, dataLength: 3}.quicFrame(),
		streamFrame{streamID: 4, offset: 12, dataLength: 3}.quicFrame(),
		pingFrame{}.quicFrame(),
		streamFrame{streamID: 4, offset: 15, dataLength: 3}.quicFrame(),
		streamFrame{streamID: 8, dataLength: 3}.quicFrame(),
		streamFrame{streamID: 8, offset: 6, dataLength: 3}.quicFrame(),
	}
	if !reflect.DeepEqual(notify.frames, want) {
		t.Fatalf("ACK notifications %v, want %v", notify.frames, want)
	}
	if !m.zeroRTTPacketAcked || !m.oneRTTPacketAcked || m.unackedPackets.aggregatedStreamFrame.streamID != maxQuicStreamID {
		t.Fatal("ACK did not finish both encryption levels")
	}
}

func TestAggregateStreamAckLengthLimit(t *testing.T) {
	var notify streamAckTestNotifier
	u := newUnackedPacketMap()
	u.setSessionNotifier(&notify)
	var offset uint64
	for _, n := range []uint64{65534, 1, 1} {
		info := u.packets.EmplaceBack(transmissionInfo{encryptionLevel: application, retransmittableFrames: []quicFrame{
			streamFrame{streamID: 0, offset: offset, dataLength: uint16(n)}.quicFrame(),
		}})
		u.maybeAggregateAckedStreamFrame(uint64(u.packets.Size()), 0, time.Time{}, &info)
		offset += n
	}
	u.notifyAggregatedStreamFrameAcked(0)
	if len(notify.frames) != 2 || notify.frames[0].streamFrame.dataLength != 65535 ||
		notify.frames[1].streamFrame.offset != 65535 || notify.frames[1].streamFrame.dataLength != 1 {
		t.Fatalf("QuicPacketLength overflow, notifications %v", notify.frames)
	}
}

func TestUnackedPacketRetainedAfterLoss(t *testing.T) {
	u := newUnackedPacketMap()
	now := time.Unix(500, 0)
	first := newSerializedPacket(1, 1, make([]byte, 500), false)
	first.encryptionLevel = application
	third := newSerializedPacket(3, 1, make([]byte, 500), false)
	third.encryptionLevel = handshake
	u.addSentPacket(&first, now, true, true)
	u.addSentPacket(&third, now, true, true)

	if u.isUnacked(2) || u.packetsInFlight != 2 || !u.hasMultipleInFlightPackets() {
		t.Fatal("skipped packet entered flight")
	}
	u.increaseLargestAcked(3)
	info := u.getTransmissionInfo(1)
	u.removeFromInFlight(info)
	info.state, info.firstSentAfterLoss = packetLost, 4
	u.removeObsoletePackets()
	if u.leastUnacked != 1 || !u.isUnacked(1) || u.hasMultipleInFlightPackets() ||
		!u.getLastInFlightPacketSentTime(applicationData).IsZero() || u.getLastInFlightPacketSentTime(handshakeData) != now {
		t.Fatal("lost packet was retired before a later transmission was ACKed")
	}
	u.increaseLargestAcked(4)
	u.removeObsoletePackets()
	if u.leastUnacked != 3 || u.isUnacked(1) || !u.isUnacked(3) {
		t.Fatal("lost packet retained after ACK of first post-loss packet")
	}
}

type relocatingPacketNotifier struct {
	packetTestNotifier
	manager               *sentPacketManager
	sent, timeReceived    time.Time
	ackDelay              time.Duration
	retransmitted, refuse bool
}

func (n *relocatingPacketNotifier) send() {
	n.manager.sendTestPacket(n.manager.unackedPackets.largestSentPacket+1, application, n.sent, 100, []quicFrame{pingFrame{}.quicFrame()}, false)
}

func (n *relocatingPacketNotifier) retransmitFrames(records []quicFrame, _ transmissionType) bool {
	if n.refuse {
		return false
	}
	n.probes += len(records)
	n.send()
	return true
}

func (n *relocatingPacketNotifier) onFrameAcked(_ quicFrame, delay time.Duration, received time.Time, isRetransmission bool) bool {
	n.acked++
	n.ackDelay, n.timeReceived, n.retransmitted = delay, received, isRetransmission
	n.send()
	return false
}

func TestPacketCallbacksMayRelocateUnackedDeque(t *testing.T) {
	for _, op := range []string{"ack", "retransmitted-ack", "probe", "refuse"} {
		t.Run(op, func(t *testing.T) {
			now := time.Unix(1200, 0)
			n := &relocatingPacketNotifier{sent: now}
			m := newTestSentPacketManager(n, &quicConnectionStats{})
			n.manager = m
			m.handshakeFinished = true
			for i := uint64(1); i <= 3; i++ {
				m.sendTestPacket(i, application, now, 500, []quicFrame{pingFrame{}.quicFrame()}, op == "retransmitted-ack")
			}
			old := m.unackedPackets.getTransmissionInfo(1)
			if op == "probe" || op == "refuse" {
				n.refuse = op == "refuse"
				m.clock = mockClock{now.Add(time.Second)}
				m.onRetransmissionTimeout()
				m.maybeSendProbePacket()
			} else {
				m.markPacketHandled(1, now.Add(time.Second), time.Millisecond, now, old)
			}
			current := m.unackedPackets.getTransmissionInfo(1)
			if op == "refuse" {
				if old != current || current.state != outstanding || m.pendingTimerTransmissionCount != 1 {
					t.Fatal("failed retransmission changed packet")
				}
				return
			}
			if old == current {
				t.Fatal("fixture did not relocate storage")
			}
			if op == "probe" {
				if current.state != ptoRetransmitted || n.probes != 1 || m.pendingTimerTransmissionCount != 0 || m.stats.ptoCount != 1 {
					t.Fatalf("probe state %+v", current)
				}
				return
			}
			if current.state != packetAcked || current.inFlight || len(current.retransmittableFrames) != 0 || m.unackedPackets.bytesInFlight != 1100 || n.acked != 1 || n.timeReceived != now || n.ackDelay != time.Millisecond {
				t.Fatalf("ack state %+v, notification %+v", current, n)
			}
			if n.retransmitted != (op == "retransmitted-ack") {
				t.Fatal("wrong retransmission bit")
			}
			if n.retransmitted && (m.stats.packetsSpuriouslyRetransmitted != 1 || m.stats.bytesSpuriouslyRetransmitted != 500) {
				t.Fatalf("spurious retransmission %+v", m.stats)
			}
		})
	}
}

func TestPacketMapTransmissionMetadata(t *testing.T) {
	u := newUnackedPacketMap()
	now := time.Unix(500, 0)
	p := newSerializedPacket(1, 1, make([]byte, 800), false)
	p.encryptionLevel = handshake
	p.hasCryptoHandshake = true
	p.hasAck = true
	p.largestAcked = 15
	p.retransmittableFrames = []quicFrame{cryptoFrame{dataLength: 310}.quicFrame()}
	u.addSentPacket(&p, now, true, true)
	if p.retransmittableFrames != nil || !u.getTransmissionInfo(1).hasCryptoHandshake || u.lastCryptoPacketSentTime != now || u.lastInFlightPacketSentTime != now ||
		u.largestSentLargestAcked != 15 || u.getLargestSentRetransmittableOfPacketNumberSpace(handshakeData) != 1 || u.getLargestSentRetransmittableOfPacketNumberSpace(spaceCount) != noPacketNumber {
		t.Fatal("lost sent metadata")
	}
	p = newSerializedPacket(3, 1, make([]byte, 300), false)
	p.encryptionLevel = application
	u.addSentPacket(&p, now.Add(time.Second), false, false)
	if u.getTransmissionInfo(2).state != neverSent || u.getTransmissionInfo(3).state != notContributingRTT || u.largestSentLargestAcked != 15 || u.getLargestSentRetransmittableOfPacketNumberSpace(applicationData) != noPacketNumber {
		t.Fatal("nonflight and skipped packets")
	}
}
