// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/frames/quic_ack_frame.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import "time"

type packetNumberQueue intervalSet

type ecnCounts struct{ ect0, ect1, ce uint64 }

type ackFrame struct {
	largestAcked uint64
	ackDelayTime time.Duration
	packets      packetNumberQueue
	ecnCounters  *ecnCounts
}

func largestAcked(frame *ackFrame) uint64 { return frame.largestAcked }

func isAwaitingPacket(frame *ackFrame, packetNumber, peerLeastPacketAwaitingAck uint64) bool {
	return (peerLeastPacketAwaitingAck == noPacketNumber || packetNumber >= peerLeastPacketAwaitingAck) &&
		!frame.packets.contains(packetNumber)
}

func (q *packetNumberQueue) add(packetNumber uint64) {
	if packetNumber == noPacketNumber {
		return
	}
	(*intervalSet)(q).addOptimizedForAppend(packetNumber, packetNumber+1)
}

func (q *packetNumberQueue) addRange(lower, higher uint64) {
	if lower == noPacketNumber || higher == noPacketNumber || lower >= higher {
		return
	}
	(*intervalSet)(q).addOptimizedForAppend(lower, higher)
}

func (q *packetNumberQueue) removeUpTo(higher uint64) bool {
	if higher == noPacketNumber || q.empty() {
		return false
	}
	return (*intervalSet)(q).trimLessThan(higher)
}

func (q *packetNumberQueue) removeSmallestInterval() {
	(*intervalSet)(q).popFront()
}

func (q packetNumberQueue) contains(packetNumber uint64) bool {
	if packetNumber == noPacketNumber {
		return false
	}
	return intervalSet(q).contains(packetNumber)
}

func (q packetNumberQueue) empty() bool                { return len(q) == 0 }
func (q packetNumberQueue) min() uint64                { return q[0].lo }
func (q packetNumberQueue) max() uint64                { return q[len(q)-1].hi - 1 }
func (q packetNumberQueue) numIntervals() int          { return len(q) }
func (q packetNumberQueue) lastIntervalLength() uint64 { return q[len(q)-1].length() }
