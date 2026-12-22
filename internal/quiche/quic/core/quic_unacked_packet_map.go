// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_unacked_packet_map.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"time"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

type sessionNotifier interface {
	onFrameAcked(quicFrame, time.Duration, time.Time, bool) bool
	onFrameLost(quicFrame)
	retransmitFrames([]quicFrame, transmissionType) bool
	isFrameOutstanding(quicFrame) bool
}

// QuicPacketLength is a uint16 in this version of QUICHE.
func willStreamFrameLengthSumWrapAround(lhs, rhs uint16) bool {
	return 0xffff-lhs < rhs
}

type unackedPacketMap struct {
	largestSentPacket                 uint64
	largestSentRetransmittable        [spaceCount]uint64
	largestSentLargestAcked           uint64
	largestAcked                      uint64
	largestAckedPackets               [spaceCount]uint64
	packets                           common.QuicheCircularDeque[transmissionInfo]
	leastUnacked                      uint64
	bytesInFlight                     uint64
	bytesInFlightPerPacketNumberSpace [spaceCount]uint64
	packetsInFlight                   uint64
	lastInFlightPacketSentTime        time.Time
	lastInFlightPacketsSentTime       [spaceCount]time.Time
	lastCryptoPacketSentTime          time.Time
	aggregatedStreamFrame             streamFrame
	sessionNotifier                   sessionNotifier
}

func newUnackedPacketMap() unackedPacketMap {
	u := unackedPacketMap{
		largestSentPacket:       noPacketNumber,
		largestAcked:            noPacketNumber,
		largestSentLargestAcked: noPacketNumber,
		leastUnacked:            firstSendingPacketNumber,
		aggregatedStreamFrame:   streamFrame{streamID: maxQuicStreamID},
	}
	for i := range u.largestAckedPackets {
		u.largestAckedPackets[i] = noPacketNumber
		u.largestSentRetransmittable[i] = noPacketNumber
	}
	return u
}

func (u *unackedPacketMap) addSentPacket(packet *serializedPacket, sentTime time.Time, setInFlight, measureRTT bool) {
	packetNumber := packet.packetNumber
	bytesSent := uint16(len(packet.encryptedBuffer))
	for u.leastUnacked+uint64(u.packets.Size()) < packetNumber {
		u.packets.PushBack(newTransmissionInfo(initial, notRetransmission, time.Time{}, 0, false, false))
		u.packets.Back().state = neverSent
	}

	hasCryptoHandshake := packet.hasCryptoHandshake
	info := newTransmissionInfo(packet.encryptionLevel, packet.transmissionType, sentTime, bytesSent, hasCryptoHandshake, packet.hasAckFrequency)
	info.largestAcked = packet.largestAcked
	updateMaxPacketNumber(&u.largestSentLargestAcked, packet.largestAcked)
	if !measureRTT {
		info.state = notContributingRTT
	}
	u.largestSentPacket = packetNumber
	if setInFlight {
		packetNumberSpace := getPacketNumberSpace(info.encryptionLevel)
		u.bytesInFlight += uint64(bytesSent)
		u.bytesInFlightPerPacketNumberSpace[packetNumberSpace] += uint64(bytesSent)
		u.packetsInFlight++
		info.inFlight = true
		u.largestSentRetransmittable[packetNumberSpace] = packetNumber
		u.lastInFlightPacketSentTime = sentTime
		u.lastInFlightPacketsSentTime[packetNumberSpace] = sentTime
	}
	u.packets.PushBack(info)
	if hasCryptoHandshake {
		u.lastCryptoPacketSentTime = sentTime
	}
	// Move the frame list. STREAM and CRYPTO carry offsets into their
	// send buffers, so the loss history never owns a copy of those bytes.
	u.packets.Back().retransmittableFrames = packet.retransmittableFrames
	packet.retransmittableFrames = nil
}

func (u *unackedPacketMap) removeObsoletePackets() {
	for !u.packets.Empty() {
		if !u.isPacketUseless(u.leastUnacked, u.packets.Front()) {
			break
		}
		u.packets.PopFront()
		u.leastUnacked++
	}
}

func (u *unackedPacketMap) hasRetransmittableFrames(info *transmissionInfo) bool {
	if !isAckable(info.state) {
		return false
	}
	for _, frame := range info.retransmittableFrames {
		if u.sessionNotifier.isFrameOutstanding(frame) {
			return true
		}
	}
	return false
}

func (u *unackedPacketMap) removeRetransmittability(info *transmissionInfo) {
	info.retransmittableFrames = nil
	info.firstSentAfterLoss = noPacketNumber
}

func (u *unackedPacketMap) increaseLargestAcked(largestAcked uint64) {
	u.largestAcked = largestAcked
}

func (u *unackedPacketMap) maybeUpdateLargestAckedOfPacketNumberSpace(space packetNumberSpace, packetNumber uint64) {
	updateMaxPacketNumber(&u.largestAckedPackets[space], packetNumber)
}

func (u *unackedPacketMap) isPacketUsefulForMeasuringRTT(packetNumber uint64, info *transmissionInfo) bool {
	return isAckable(info.state) &&
		(u.largestAcked == noPacketNumber || packetNumber > u.largestAcked) &&
		info.state != notContributingRTT
}

func (u *unackedPacketMap) isPacketUsefulForCongestionControl(info *transmissionInfo) bool {
	return info.inFlight
}

func (u *unackedPacketMap) isPacketUsefulForRetransmittableData(info *transmissionInfo) bool {
	return info.firstSentAfterLoss != noPacketNumber &&
		(u.largestAcked == noPacketNumber || info.firstSentAfterLoss > u.largestAcked)
}

func (u *unackedPacketMap) isPacketUseless(packetNumber uint64, info *transmissionInfo) bool {
	return !u.isPacketUsefulForMeasuringRTT(packetNumber, info) &&
		!u.isPacketUsefulForCongestionControl(info) &&
		!u.isPacketUsefulForRetransmittableData(info)
}

func (u *unackedPacketMap) isUnacked(packetNumber uint64) bool {
	if packetNumber < u.leastUnacked || packetNumber >= u.leastUnacked+uint64(u.packets.Size()) {
		return false
	}
	return !u.isPacketUseless(packetNumber, u.getTransmissionInfo(packetNumber))
}

func (u *unackedPacketMap) removeFromInFlight(info *transmissionInfo) {
	if info.inFlight {
		u.bytesInFlight -= uint64(info.bytesSent)
		u.packetsInFlight--
		space := getPacketNumberSpace(info.encryptionLevel)
		if u.bytesInFlightPerPacketNumberSpace[space] < uint64(info.bytesSent) {
			u.bytesInFlightPerPacketNumberSpace[space] = 0
		} else {
			u.bytesInFlightPerPacketNumberSpace[space] -= uint64(info.bytesSent)
		}
		if u.bytesInFlightPerPacketNumberSpace[space] == 0 {
			u.lastInFlightPacketsSentTime[space] = time.Time{}
		}
		info.inFlight = false
	}
}

func (u *unackedPacketMap) neuterUnencryptedPackets() {
	for i := 0; i < u.packets.Size(); i++ {
		info := u.packets.At(i)
		if len(info.retransmittableFrames) != 0 && info.encryptionLevel == initial {
			u.removeFromInFlight(info)
			info.state = neutered
			u.notifyFramesAcked(u.leastUnacked+uint64(i), 0, time.Time{}, &info)
		}
	}
}

func (u *unackedPacketMap) neuterHandshakePackets() {
	for i := 0; i < u.packets.Size(); i++ {
		info := u.packets.At(i)
		if len(info.retransmittableFrames) != 0 && getPacketNumberSpace(info.encryptionLevel) == handshakeData {
			u.removeFromInFlight(info)
			info.state = neutered
			u.notifyFramesAcked(u.leastUnacked+uint64(i), 0, time.Time{}, &info)
		}
	}
}

func (u *unackedPacketMap) hasInFlightPackets() bool {
	return u.bytesInFlight > 0
}

func (u *unackedPacketMap) getTransmissionInfo(packetNumber uint64) *transmissionInfo {
	return u.packets.At(int(packetNumber - u.leastUnacked))
}

func (u *unackedPacketMap) hasMultipleInFlightPackets() bool {
	if u.bytesInFlight > defaultTCPMSS {
		return true
	}
	numInFlight := 0
	for i := u.packets.Size() - 1; i >= 0; i-- {
		if u.packets.At(i).inFlight {
			numInFlight++
		}
		if numInFlight > 1 {
			return true
		}
	}
	return false
}

func (u *unackedPacketMap) setSessionNotifier(notifier sessionNotifier) {
	u.sessionNotifier = notifier
}

func (u *unackedPacketMap) notifyFramesAcked(packetNumber uint64, ackDelay time.Duration, receiveTimestamp time.Time, info **transmissionInfo) bool {
	if u.sessionNotifier == nil {
		return false
	}
	newDataAcked := false
	isRetransmission := (*info).transmissionType != notRetransmission
	// Retain the immutable frames independently of the deque. A
	// callback can send a new packet and relocate the transmission entry.
	frames := (*info).retransmittableFrames
	for _, frame := range frames {
		if u.sessionNotifier.onFrameAcked(frame, ackDelay, receiveTimestamp, isRetransmission) {
			newDataAcked = true
		}
	}
	*info = u.getTransmissionInfo(packetNumber)
	return newDataAcked
}

func (u *unackedPacketMap) notifyFramesLost(info *transmissionInfo, _ transmissionType) {
	for _, frame := range info.retransmittableFrames {
		u.sessionNotifier.onFrameLost(frame)
	}
}

func (u *unackedPacketMap) retransmitFrames(info *transmissionInfo, typ transmissionType) bool {
	return u.sessionNotifier.retransmitFrames(info.retransmittableFrames, typ)
}

func (u *unackedPacketMap) maybeAggregateAckedStreamFrame(packetNumber uint64, ackDelay time.Duration, receiveTimestamp time.Time, info **transmissionInfo) {
	if u.sessionNotifier == nil {
		return
	}
	frames := (*info).retransmittableFrames
	for _, frame := range frames {
		aggregate := &u.aggregatedStreamFrame
		canAggregate := frame.typ == frameStream &&
			frame.streamFrame.streamID == aggregate.streamID &&
			frame.streamFrame.offset == aggregate.offset+uint64(aggregate.dataLength) &&
			!willStreamFrameLengthSumWrapAround(aggregate.dataLength, frame.streamFrame.dataLength)
		if canAggregate {
			aggregate.dataLength += frame.streamFrame.dataLength
			aggregate.fin = frame.streamFrame.fin
			if aggregate.fin {
				u.notifyAggregatedStreamFrameAcked(ackDelay)
			}
			continue
		}
		u.notifyAggregatedStreamFrameAcked(ackDelay)
		if frame.typ != frameStream || frame.streamFrame.fin {
			u.sessionNotifier.onFrameAcked(frame, ackDelay, receiveTimestamp, false)
			continue
		}
		aggregate.streamID = frame.streamFrame.streamID
		aggregate.offset = frame.streamFrame.offset
		aggregate.dataLength = frame.streamFrame.dataLength
		aggregate.fin = frame.streamFrame.fin
	}
	*info = u.getTransmissionInfo(packetNumber)
}

func (u *unackedPacketMap) notifyAggregatedStreamFrameAcked(ackDelay time.Duration) {
	if u.aggregatedStreamFrame.streamID == maxQuicStreamID || u.sessionNotifier == nil {
		return
	}
	u.sessionNotifier.onFrameAcked(u.aggregatedStreamFrame.quicFrame(), ackDelay, time.Time{}, false)
	u.aggregatedStreamFrame.streamID = maxQuicStreamID
}

func (u *unackedPacketMap) getPacketNumberSpace(packetNumber uint64) packetNumberSpace {
	return getPacketNumberSpace(u.getTransmissionInfo(packetNumber).encryptionLevel)
}

func (u *unackedPacketMap) getLargestAckedOfPacketNumberSpace(space packetNumberSpace) uint64 {
	if space >= spaceCount {
		return noPacketNumber
	}
	return u.largestAckedPackets[space]
}

func (u *unackedPacketMap) getLastInFlightPacketSentTime(space packetNumberSpace) time.Time {
	if space >= spaceCount {
		return time.Time{}
	}
	return u.lastInFlightPacketsSentTime[space]
}

func (u *unackedPacketMap) getLargestSentRetransmittableOfPacketNumberSpace(space packetNumberSpace) uint64 {
	if space >= spaceCount {
		return noPacketNumber
	}
	return u.largestSentRetransmittable[space]
}

func (u *unackedPacketMap) getFirstInFlightTransmissionInfoOfSpace(space packetNumberSpace) *transmissionInfo {
	for i := 0; i < u.packets.Size(); i++ {
		info := u.packets.At(i)
		if info.inFlight && getPacketNumberSpace(info.encryptionLevel) == space {
			return info
		}
	}
	return nil
}
