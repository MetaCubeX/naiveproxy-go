package core

import "testing"

func TestPacketNumberQueue(t *testing.T) {
	var q packetNumberQueue
	q.add(noPacketNumber)
	q.addRange(4, noPacketNumber)
	q.addRange(noPacketNumber, 9)
	q.addRange(8, 8)
	q.addRange(9, 8)
	if !q.empty() || q.removeUpTo(10) || q.contains(noPacketNumber) {
		t.Fatal(q)
	}
	q.add(4)
	q.addRange(11, 14)
	q.addRange(9, 11)
	q.addRange(10, 13)
	q.add(14)
	q.addRange(1, 4)
	if q.numIntervals() != 2 || q.min() != 1 || q.max() != 14 || q.lastIntervalLength() != 6 {
		t.Fatal(q)
	}
	a := &ackFrame{largestAcked: q.max(), packets: q}
	if largestAcked(a) != 14 || isAwaitingPacket(a, 4, noPacketNumber) || !isAwaitingPacket(a, 8, 8) || isAwaitingPacket(a, 8, 9) {
		t.Fatal(a)
	}
	if q.removeUpTo(noPacketNumber) || q.removeUpTo(1) || !q.removeUpTo(3) || q.min() != 3 {
		t.Fatal(q)
	}
	q.removeSmallestInterval()
	if q.numIntervals() != 1 || q.min() != 9 || !q.removeUpTo(15) || !q.empty() {
		t.Fatal(q)
	}
}
