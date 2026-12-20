// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5.

package core

import "github.com/metacubex/naiveproxy-go/internal/quiche/common"

const (
	quicFrameTypeSize   = 1
	pathFrameBufferSize = 8
)

func ackECNCountSize(frame *ackFrame) int {
	if frame.ecnCounters == nil {
		return 0
	}
	return common.GetVarInt62Len(frame.ecnCounters.ect0) + common.GetVarInt62Len(frame.ecnCounters.ect1) + common.GetVarInt62Len(frame.ecnCounters.ce)
}

func ackHasECN(typ uint64) bool {
	switch typ {
	case fAckECN, fAckReceiveTimestampsECN:
		return true
	default:
		return false
	}
}

// Receive timestamps are not negotiated by the client.
func selectAckFrameType(hasECN bool) uint64 {
	if hasECN {
		return fAckECN
	}
	return fAck
}

func getMinStreamFrameSize(streamID uint32, offset uint64, lastFrameInPacket bool, dataLength int) int {
	size := quicFrameTypeSize + common.GetVarInt62Len(uint64(streamID))
	if !lastFrameInPacket {
		size += common.GetVarInt62Len(uint64(dataLength))
	}
	if offset != 0 {
		size += common.GetVarInt62Len(offset)
	}
	return size
}

func getMinCryptoFrameSize(offset uint64, dataLength int) int {
	return quicFrameTypeSize + common.GetVarInt62Len(offset) + common.GetVarInt62Len(uint64(dataLength))
}

func getDatagramFrameSize(lastFrameInPacket bool, length int) int {
	size := quicFrameTypeSize
	if !lastFrameInPacket {
		size += common.GetVarInt62Len(uint64(length))
	}
	return size + length
}

func (q *quicFramer) getMinAckFrameSize(frame *ackFrame) int {
	minSize := common.GetVarInt62Len(selectAckFrameType(frame.ecnCounters != nil))
	minSize += common.GetVarInt62Len(largestAcked(frame))
	minSize += common.GetVarInt62Len(uint64(frame.ackDelayTime.Microseconds()) >> q.localAckDelayExponent)
	minSize += common.GetVarInt62Len(0)
	var firstBlockValue uint64
	if !frame.packets.empty() {
		firstBlockValue = frame.packets.lastIntervalLength() - 1
	}
	minSize += common.GetVarInt62Len(firstBlockValue)
	minSize += ackECNCountSize(frame)
	return minSize
}

func getRSTStreamFrameSize(frame quicFrame) int {
	return common.GetVarInt62Len(uint64(frame.id)) + common.GetVarInt62Len(frame.offset) + quicFrameTypeSize + common.GetVarInt62Len(frame.value)
}

func getConnectionCloseFrameSize(frame *ConnectionError) int {
	truncatedErrorStringSize := truncatedErrorStringSize(generateErrorString(frame.Reason, frame.internal))
	frameSize := truncatedErrorStringSize + common.GetVarInt62Len(uint64(truncatedErrorStringSize)) +
		quicFrameTypeSize + common.GetVarInt62Len(frame.Code)
	if frame.Application {
		return frameSize
	}
	return frameSize + common.GetVarInt62Len(frame.FrameType)
}

func getWindowUpdateFrameSize(frame quicFrame) int {
	if frame.id == invalidStreamID {
		return quicFrameTypeSize + common.GetVarInt62Len(frame.offset)
	}
	return quicFrameTypeSize + common.GetVarInt62Len(frame.offset) + common.GetVarInt62Len(uint64(frame.id))
}

func getMaxStreamsFrameSize(frame quicFrame) int {
	return quicFrameTypeSize + common.GetVarInt62Len(uint64(frame.streamCount))
}

func getStreamsBlockedFrameSize(frame quicFrame) int {
	return quicFrameTypeSize + common.GetVarInt62Len(uint64(frame.streamCount))
}

func getBlockedFrameSize(frame quicFrame) int {
	if frame.id == invalidStreamID {
		return quicFrameTypeSize + common.GetVarInt62Len(frame.offset)
	}
	return quicFrameTypeSize + common.GetVarInt62Len(frame.offset) + common.GetVarInt62Len(uint64(frame.id))
}

func getStopSendingFrameSize(frame quicFrame) int {
	return quicFrameTypeSize + common.GetVarInt62Len(uint64(frame.id)) + common.GetVarInt62Len(frame.value)
}

func getAckFrequencyFrameSize(frame *ackFrequencyFrame) int {
	return common.GetVarInt62Len(fAckFrequency) + common.GetVarInt62Len(frame.sequenceNumber) + common.GetVarInt62Len(frame.ackElicitingThreshold) +
		common.GetVarInt62Len(uint64(frame.requestedMaxAckDelay.Microseconds())) + common.GetVarInt62Len(frame.reorderingThreshold)
}

func getPathChallengeFrameSize() int {
	return quicFrameTypeSize + pathFrameBufferSize
}

func getPathResponseFrameSize() int {
	return quicFrameTypeSize + pathFrameBufferSize
}

func getRetransmittableControlFrameSize(frame quicFrame) int {
	switch frame.typ {
	case fPing:
		return quicFrameTypeSize
	case fRSTStream:
		return getRSTStreamFrameSize(frame)
	case fConnectionClose, fApplicationClose:
		return getConnectionCloseFrameSize(frame.close)
	case fMaxData, fMaxStreamData:
		return getWindowUpdateFrameSize(frame)
	case fDataBlocked, fStreamDataBlocked:
		return getBlockedFrameSize(frame)
	case fNewConnectionID:
		return getNewConnectionIDFrameSize(frame.newID)
	case fRetireConnectionID:
		return getRetireConnectionIDFrameSize(frame)
	case fNewToken:
		return getNewTokenFrameSize(frame)
	case fMaxStreamsBidirectional, fMaxStreamsUnidirectional:
		return getMaxStreamsFrameSize(frame)
	case fStreamsBlockedBidirectional, fStreamsBlockedUnidirectional:
		return getStreamsBlockedFrameSize(frame)
	case fPathResponse:
		return getPathResponseFrameSize()
	case fPathChallenge:
		return getPathChallengeFrameSize()
	case fStopSending:
		return getStopSendingFrameSize(frame)
	case fHandshakeDone:
		return quicFrameTypeSize
	case fAckFrequency:
		return getAckFrequencyFrameSize(frame.frequency)
	case fImmediateAck:
		return common.GetVarInt62Len(fImmediateAck)
	}
	return 0
}

func getNewConnectionIDFrameSize(frame *newConnectionIDFrame) int {
	return quicFrameTypeSize + common.GetVarInt62Len(frame.sequenceNumber) + common.GetVarInt62Len(frame.retirePriorTo) +
		connectionIDLengthSize + len(frame.connectionID) + len(frame.statelessResetToken)
}

func getRetireConnectionIDFrameSize(frame quicFrame) int {
	return quicFrameTypeSize + common.GetVarInt62Len(frame.value)
}

func getNewTokenFrameSize(frame quicFrame) int {
	return quicFrameTypeSize + common.GetVarInt62Len(uint64(len(frame.data))) + len(frame.data)
}

func (q *quicFramer) getSerializedFrameLength(frame quicFrame, freeBytes int, firstFrame, lastFrame bool) int {
	if (frame.typ == fAck || frame.typ == fAckECN) && frame.ack == nil {
		q.raiseError(qInternalError)
		return 0
	}
	if frame.typ == fPadding {
		if frame.value == ^uint64(0) {
			return freeBytes
		}
		if uint64(freeBytes) < frame.value {
			return freeBytes
		}
		return int(frame.value)
	}
	frameLen := q.computeFrameLength(frame, lastFrame)
	if frameLen <= freeBytes {
		return frameLen
	}
	if !firstFrame {
		return 0
	}
	canTruncate := (frame.typ == fAck || frame.typ == fAckECN) && freeBytes >= q.getMinAckFrameSize(frame.ack)
	if canTruncate {
		return freeBytes
	}
	return 0
}

func (q *quicFramer) appendIETFFrames(frames []quicFrame, writer *dataWriter) int {
	for i, frame := range frames {
		lastFrameInPacket := i == len(frames)-1
		if !q.appendIETFFrameType(writer, frame, lastFrameInPacket) {
			return 0
		}
		switch frame.typ {
		case fPadding:
			if !q.appendPaddingFrame(writer, frame) {
				return 0
			}
		case fStream:
			if !q.appendIETFStreamFrame(writer, frame, lastFrameInPacket) {
				return 0
			}
		case fAck, fAckECN:
			if !q.appendIETFAckFrameAndTypeByte(writer, frame.ack) {
				return 0
			}
		case fPing:
			break
		case fRSTStream:
			if !q.appendIETFResetStreamFrame(writer, frame) {
				return 0
			}
		case fConnectionClose, fApplicationClose:
			if !q.appendIETFConnectionCloseFrame(writer, frame.close) {
				return 0
			}
		case fMaxData, fMaxStreamData:
			if frame.id == invalidStreamID {
				if !q.appendMaxDataFrame(writer, frame) {
					return 0
				}
			} else {
				if !q.appendMaxStreamDataFrame(writer, frame) {
					return 0
				}
			}
		case fDataBlocked, fStreamDataBlocked:
			if !q.appendBlockedFrame(writer, frame) {
				return 0
			}
		case fMaxStreamsBidirectional, fMaxStreamsUnidirectional:
			if !q.appendMaxStreamsFrame(writer, frame) {
				return 0
			}
		case fStreamsBlockedBidirectional, fStreamsBlockedUnidirectional:
			if !q.appendStreamsBlockedFrame(writer, frame) {
				return 0
			}
		case fNewConnectionID:
			if !q.appendNewConnectionIDFrame(writer, frame.newID) {
				return 0
			}
		case fRetireConnectionID:
			if !q.appendRetireConnectionIDFrame(writer, frame) {
				return 0
			}
		case fNewToken:
			if !q.appendNewTokenFrame(writer, frame) {
				return 0
			}
		case fStopSending:
			if !q.appendStopSendingFrame(writer, frame) {
				return 0
			}
		case fPathChallenge:
			if !q.appendPathChallengeFrame(writer, frame) {
				return 0
			}
		case fPathResponse:
			if !q.appendPathResponseFrame(writer, frame) {
				return 0
			}
		case fExtensionDatagramV99, fExtensionDatagramNoLengthV99:
			if !q.appendDatagramFrameAndTypeByte(writer, frame, lastFrameInPacket) {
				return 0
			}
		case fCrypto:
			if !q.appendCryptoFrame(writer, frame) {
				return 0
			}
		case fHandshakeDone:
			break
		case fAckFrequency:
			if !q.appendAckFrequencyFrame(writer, frame.frequency) {
				return 0
			}
		case fImmediateAck:
			break
		default:
			q.detailedError = "Tried to append unknown frame type."
			q.raiseError(qInvalidFrameData)
			return 0
		}
	}
	return writer.Length()
}

func (q *quicFramer) getIETFAckFrameSize(frame *ackFrame) int {
	sendECN := frame.ecnCounters != nil
	ackFrameSize := common.GetVarInt62Len(selectAckFrameType(sendECN))
	largestAcked := largestAcked(frame)
	ackFrameSize += common.GetVarInt62Len(largestAcked)
	ackDelayTimeUS := uint64(frame.ackDelayTime.Microseconds()) >> q.localAckDelayExponent
	ackFrameSize += common.GetVarInt62Len(ackDelayTimeUS)

	if frame.packets.empty() || frame.packets.max() != largestAcked {
		return ackFrameSize
	}
	ackFrameSize += common.GetVarInt62Len(uint64(frame.packets.numIntervals() - 1))
	i := frame.packets.numIntervals() - 1
	ackFrameSize += common.GetVarInt62Len(frame.packets[i].length() - 1)
	previousSmallest := frame.packets[i].lo
	i--
	for ; i >= 0; i-- {
		gap := previousSmallest - frame.packets[i].hi - 1
		ackRange := frame.packets[i].length() - 1
		ackFrameSize += common.GetVarInt62Len(gap) + common.GetVarInt62Len(ackRange)
		previousSmallest = frame.packets[i].lo
	}
	ackFrameSize += ackECNCountSize(frame)
	return ackFrameSize
}

func (q *quicFramer) computeFrameLength(frame quicFrame, lastFrameInPacket bool) int {
	switch frame.typ {
	case fStream:
		return getMinStreamFrameSize(frame.id, frame.offset, lastFrameInPacket, int(frame.dataLength)) + int(frame.dataLength)
	case fCrypto:
		return getMinCryptoFrameSize(frame.offset, int(frame.dataLength)) + int(frame.dataLength)
	case fAck, fAckECN:
		return q.getIETFAckFrameSize(frame.ack)
	case fExtensionDatagramV99, fExtensionDatagramNoLengthV99:
		return getDatagramFrameSize(lastFrameInPacket, len(frame.data))
	case fPadding:
		// GetSerializedFrameLength handles padding before dispatch.
		return 0
	default:
		return getRetransmittableControlFrameSize(frame)
	}
}

func (q *quicFramer) appendIETFFrameType(w *dataWriter, frame quicFrame, lastFrameInPacket bool) bool {
	// The Go frame already carries its IETF type for directional control
	// frames. ACK and DATAGRAM write their own type together with the body.
	var typeByte uint64
	switch frame.typ {
	case fPadding:
		typeByte = fPadding
	case fRSTStream:
		typeByte = fRSTStream
	case fConnectionClose, fApplicationClose:
		if frame.close.Application {
			typeByte = fApplicationClose
		} else {
			typeByte = fConnectionClose
		}
	case fMaxData, fMaxStreamData:
		if frame.id == invalidStreamID {
			typeByte = fMaxData
		} else {
			typeByte = fMaxStreamData
		}
	case fDataBlocked, fStreamDataBlocked:
		if frame.id == invalidStreamID {
			typeByte = fDataBlocked
		} else {
			typeByte = fStreamDataBlocked
		}
	case fPing:
		typeByte = fPing
	case fStream:
		typeByte = getIETFStreamFrameTypeByte(frame, lastFrameInPacket)
	case fAck, fAckECN:
		return true
	case fNewConnectionID:
		typeByte = fNewConnectionID
	case fRetireConnectionID:
		typeByte = fRetireConnectionID
	case fNewToken:
		typeByte = fNewToken
	case fMaxStreamsBidirectional, fMaxStreamsUnidirectional:
		typeByte = frame.typ
	case fStreamsBlockedBidirectional, fStreamsBlockedUnidirectional:
		typeByte = frame.typ
	case fPathResponse:
		typeByte = fPathResponse
	case fPathChallenge:
		typeByte = fPathChallenge
	case fStopSending:
		typeByte = fStopSending
	case fExtensionDatagramV99, fExtensionDatagramNoLengthV99:
		return true
	case fCrypto:
		typeByte = fCrypto
	case fHandshakeDone:
		typeByte = fHandshakeDone
	case fAckFrequency:
		typeByte = fAckFrequency
	case fImmediateAck:
		typeByte = fImmediateAck
	default:
		return false
	}
	return w.WriteVarInt62(typeByte)
}

func (q *quicFramer) appendNewTokenFrame(w *dataWriter, frame quicFrame) bool {
	if !w.WriteVarInt62(uint64(len(frame.data))) {
		q.detailedError = "Writing token length failed."
		return false
	}
	if !w.WriteBytes(frame.data) {
		q.detailedError = "Writing token buffer failed."
		return false
	}
	return true
}

func (q *quicFramer) appendIETFStreamFrame(w *dataWriter, frame quicFrame, lastFrameInPacket bool) bool {
	if !w.WriteVarInt62(uint64(frame.id)) {
		q.detailedError = "Writing stream id failed."
		return false
	}
	if frame.offset != 0 {
		if !w.WriteVarInt62(frame.offset) {
			q.detailedError = "Writing data offset failed."
			return false
		}
	}
	if !lastFrameInPacket {
		if !w.WriteVarInt62(uint64(frame.dataLength)) {
			q.detailedError = "Writing data length failed."
			return false
		}
	}
	if frame.dataLength == 0 {
		return true
	}
	if q.dataProducer == nil {
		if int(frame.dataLength) > len(frame.data) || !w.WriteBytes(frame.data[:frame.dataLength]) {
			q.detailedError = "Writing frame data failed."
			return false
		}
	} else {
		if q.dataProducer.writeStreamData(frame.id, frame.offset, uint64(frame.dataLength), w) != writeSuccess {
			q.detailedError = "Writing frame data from producer failed."
			return false
		}
	}
	return true
}

func (q *quicFramer) appendCryptoFrame(w *dataWriter, frame quicFrame) bool {
	if !w.WriteVarInt62(frame.offset) {
		q.detailedError = "Writing data offset failed."
		return false
	}
	if !w.WriteVarInt62(uint64(frame.dataLength)) {
		q.detailedError = "Writing data length failed."
		return false
	}
	if q.dataProducer == nil {
		if frame.data == nil || int(frame.dataLength) > len(frame.data) || !w.WriteBytes(frame.data[:frame.dataLength]) {
			q.detailedError = "Writing frame data failed."
			return false
		}
	} else {
		if !q.dataProducer.writeCryptoData(frame.level, frame.offset, uint64(frame.dataLength), w) {
			q.detailedError = "Writing frame data from producer failed."
			return false
		}
	}
	return true
}

func (q *quicFramer) appendAckFrequencyFrame(w *dataWriter, frame *ackFrequencyFrame) bool {
	if !w.WriteVarInt62(frame.sequenceNumber) {
		q.detailedError = "Writing sequence number failed."
		return false
	}
	if !w.WriteVarInt62(frame.ackElicitingThreshold) {
		q.detailedError = "Writing packet tolerance failed."
		return false
	}
	if !w.WriteVarInt62(uint64(frame.requestedMaxAckDelay.Microseconds())) {
		q.detailedError = "Writing max_ack_delay_us failed."
		return false
	}
	if !w.WriteVarInt62(frame.reorderingThreshold) {
		q.detailedError = "Writing reordering_threshold failed."
		return false
	}
	return true
}

func (q *quicFramer) appendIETFAckFrameAndTypeByte(w *dataWriter, frame *ackFrame) bool {
	sendECN := frame.ecnCounters != nil
	typ := selectAckFrameType(sendECN)
	ecnSize := 0
	if sendECN {
		ecnSize = ackECNCountSize(frame)
	}
	if !w.WriteVarInt62(typ) {
		q.detailedError = "No room for frame-type"
		return false
	}
	largestAcked := largestAcked(frame)
	if !w.WriteVarInt62(largestAcked) {
		q.detailedError = "No room for largest-acked in ack frame"
		return false
	}
	ackDelayTimeUS := uint64(maxVarInt)
	if frame.ackDelayTime != infiniteDuration {
		ackDelayTimeUS = uint64(frame.ackDelayTime.Microseconds()) >> q.localAckDelayExponent
	}
	if !w.WriteVarInt62(ackDelayTimeUS) {
		q.detailedError = "No room for ack-delay in ack frame"
		return false
	}
	if frame.packets.empty() || frame.packets.max() != largestAcked {
		q.detailedError = "Malformed ack frame"
		return false
	}
	ackBlockCount := uint64(frame.packets.numIntervals() - 1)
	countWriter := newWriter(w.BeginWrite(common.GetVarInt62Len(ackBlockCount)))
	if !w.WriteVarInt62(ackBlockCount) {
		q.detailedError = "No room for ack block count in ack frame"
		return false
	}
	i := frame.packets.numIntervals() - 1
	if !w.WriteVarInt62(frame.packets[i].length() - 1) {
		q.detailedError = "No room for first ack block in ack frame"
		return false
	}
	previousSmallest := frame.packets[i].lo
	i--
	var appendedAckBlocks uint64
	minTailSize := ecnSize
	for ; i >= 0; i-- {
		gap := previousSmallest - frame.packets[i].hi - 1
		ackRange := frame.packets[i].length() - 1
		blockSize := common.GetVarInt62Len(gap) + common.GetVarInt62Len(ackRange)
		if w.Remaining() < blockSize+minTailSize {
			break
		}
		if !w.WriteVarInt62(gap) || !w.WriteVarInt62(ackRange) {
			return false
		}
		previousSmallest = frame.packets[i].lo
		appendedAckBlocks++
	}
	if appendedAckBlocks < ackBlockCount {
		if common.GetVarInt62Len(appendedAckBlocks) != common.GetVarInt62Len(ackBlockCount) ||
			!countWriter.WriteVarInt62(appendedAckBlocks) {
			q.detailedError = "ACK frame truncation fails"
			return false
		}
	}
	if ackHasECN(typ) {
		if !w.WriteVarInt62(frame.ecnCounters.ect0) {
			q.detailedError = "No room for ect_0_count in ack frame"
			return false
		}
		if !w.WriteVarInt62(frame.ecnCounters.ect1) {
			q.detailedError = "No room for ect_1_count in ack frame"
			return false
		}
		if !w.WriteVarInt62(frame.ecnCounters.ce) {
			q.detailedError = "No room for ecn_ce_count in ack frame"
			return false
		}
	}
	return true
}

func (q *quicFramer) appendBlockedFrame(w *dataWriter, frame quicFrame) bool {
	if frame.id == invalidStreamID {
		return q.appendDataBlockedFrame(w, frame)
	}
	return q.appendStreamDataBlockedFrame(w, frame)
}

func (q *quicFramer) appendPaddingFrame(w *dataWriter, frame quicFrame) bool {
	if frame.value == 0 {
		return false
	}
	if frame.value == ^uint64(0) {
		w.WritePadding()
		return true
	}
	return w.WritePaddingBytes(int(frame.value) - 1)
}

func (q *quicFramer) appendDatagramFrameAndTypeByte(w *dataWriter, frame quicFrame, lastFrameInPacket bool) bool {
	typeByte := fExtensionDatagramV99
	if lastFrameInPacket {
		typeByte = fExtensionDatagramNoLengthV99
	}
	if !w.WriteUInt8(uint8(typeByte)) {
		return false
	}
	if !lastFrameInPacket && !w.WriteVarInt62(uint64(len(frame.data))) {
		return false
	}
	return w.WriteBytes(frame.data)
}

func (q *quicFramer) appendIETFConnectionCloseFrame(w *dataWriter, frame *ConnectionError) bool {
	if !w.WriteVarInt62(frame.Code) {
		q.detailedError = "Can not write connection close frame error code"
		return false
	}
	if !frame.Application {
		if !w.WriteVarInt62(frame.FrameType) {
			q.detailedError = "Writing frame type failed."
			return false
		}
	}
	finalErrorString := generateErrorString(frame.Reason, frame.internal)
	if !w.WriteStringPieceVarInt62([]byte(truncateErrorString(finalErrorString))) {
		q.detailedError = "Can not write connection close phrase"
		return false
	}
	return true
}

func (q *quicFramer) appendPathChallengeFrame(w *dataWriter, frame quicFrame) bool {
	if len(frame.data) != pathFrameBufferSize || !w.WriteBytes(frame.data) {
		q.detailedError = "Writing Path Challenge data failed."
		return false
	}
	return true
}

func (q *quicFramer) appendPathResponseFrame(w *dataWriter, frame quicFrame) bool {
	if len(frame.data) != pathFrameBufferSize || !w.WriteBytes(frame.data) {
		q.detailedError = "Writing Path Response data failed."
		return false
	}
	return true
}

func (q *quicFramer) appendIETFResetStreamFrame(w *dataWriter, frame quicFrame) bool {
	if !w.WriteVarInt62(uint64(frame.id)) {
		q.detailedError = "Writing reset-stream stream id failed."
		return false
	}
	if !w.WriteVarInt62(frame.value) {
		q.detailedError = "Writing reset-stream error code failed."
		return false
	}
	if !w.WriteVarInt62(frame.offset) {
		q.detailedError = "Writing reset-stream final-offset failed."
		return false
	}
	return true
}

func (q *quicFramer) appendStopSendingFrame(w *dataWriter, frame quicFrame) bool {
	if !w.WriteVarInt62(uint64(frame.id)) {
		q.detailedError = "Can not write stop sending stream id"
		return false
	}
	if !w.WriteVarInt62(frame.value) {
		q.detailedError = "Can not write application error code"
		return false
	}
	return true
}

func (q *quicFramer) appendMaxDataFrame(w *dataWriter, frame quicFrame) bool {
	if !w.WriteVarInt62(frame.offset) {
		q.detailedError = "Can not write MAX_DATA byte-offset"
		return false
	}
	return true
}

func (q *quicFramer) appendMaxStreamDataFrame(w *dataWriter, frame quicFrame) bool {
	if !w.WriteVarInt62(uint64(frame.id)) {
		q.detailedError = "Can not write MAX_STREAM_DATA stream id"
		return false
	}
	if !w.WriteVarInt62(frame.offset) {
		q.detailedError = "Can not write MAX_STREAM_DATA byte-offset"
		return false
	}
	return true
}

func (q *quicFramer) appendMaxStreamsFrame(w *dataWriter, frame quicFrame) bool {
	if !w.WriteVarInt62(uint64(frame.streamCount)) {
		q.detailedError = "Can not write MAX_STREAMS stream count"
		return false
	}
	return true
}

func (q *quicFramer) appendDataBlockedFrame(w *dataWriter, frame quicFrame) bool {
	if !w.WriteVarInt62(frame.offset) {
		q.detailedError = "Can not write blocked offset."
		return false
	}
	return true
}

func (q *quicFramer) appendStreamDataBlockedFrame(w *dataWriter, frame quicFrame) bool {
	if !w.WriteVarInt62(uint64(frame.id)) {
		q.detailedError = "Can not write stream blocked stream id."
		return false
	}
	if !w.WriteVarInt62(frame.offset) {
		q.detailedError = "Can not write stream blocked offset."
		return false
	}
	return true
}

func (q *quicFramer) appendStreamsBlockedFrame(w *dataWriter, frame quicFrame) bool {
	if !w.WriteVarInt62(uint64(frame.streamCount)) {
		q.detailedError = "Can not write STREAMS_BLOCKED stream count"
		return false
	}
	return true
}

func (q *quicFramer) appendNewConnectionIDFrame(w *dataWriter, frame *newConnectionIDFrame) bool {
	if !w.WriteVarInt62(frame.sequenceNumber) {
		q.detailedError = "Can not write New Connection ID sequence number"
		return false
	}
	if !w.WriteVarInt62(frame.retirePriorTo) {
		q.detailedError = "Can not write New Connection ID retire_prior_to"
		return false
	}
	if !w.writeLengthPrefixedConnectionID(frame.connectionID) {
		q.detailedError = "Can not write New Connection ID frame connection ID"
		return false
	}
	if !w.WriteBytes(frame.statelessResetToken[:]) {
		q.detailedError = "Can not write New Connection ID Reset Token"
		return false
	}
	return true
}

func (q *quicFramer) appendRetireConnectionIDFrame(w *dataWriter, frame quicFrame) bool {
	if !w.WriteVarInt62(frame.value) {
		q.detailedError = "Can not write Retire Connection ID sequence number"
		return false
	}
	return true
}

func getIETFStreamFrameTypeByte(frame quicFrame, lastFrameInPacket bool) uint64 {
	typeByte := fStream
	if !lastFrameInPacket {
		typeByte |= ietfStreamFrameLenBit
	}
	if frame.offset != 0 {
		typeByte |= ietfStreamFrameOffBit
	}
	if frame.fin {
		typeByte |= ietfStreamFrameFinBit
	}
	return typeByte
}
