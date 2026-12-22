// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5.

package core

import "github.com/metacubex/naiveproxy-go/internal/quiche/common"

const quicFrameTypeSize = 1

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

func getRSTStreamFrameSize(frame *rstStreamFrame) int {
	return common.GetVarInt62Len(uint64(frame.streamID)) + common.GetVarInt62Len(frame.byteOffset) + quicFrameTypeSize + common.GetVarInt62Len(frame.ietfErrorCode)
}

func getConnectionCloseFrameSize(frame *ConnectionError) int {
	truncatedErrorStringSize := truncatedErrorStringSize(generateErrorString(frame.Reason, frame.internal))
	frameSize := truncatedErrorStringSize +
		common.GetVarInt62Len(uint64(truncatedErrorStringSize)) +
		quicFrameTypeSize + common.GetVarInt62Len(frame.Code)
	if frame.Application {
		return frameSize
	}
	return frameSize + common.GetVarInt62Len(frame.FrameType)
}

func getWindowUpdateFrameSize(frame windowUpdateFrame) int {
	if frame.streamID == getInvalidStreamID() {
		return quicFrameTypeSize + common.GetVarInt62Len(frame.maxData)
	}
	return quicFrameTypeSize + common.GetVarInt62Len(frame.maxData) + common.GetVarInt62Len(uint64(frame.streamID))
}

func getMaxStreamsFrameSize(frame maxStreamsFrame) int {
	return quicFrameTypeSize + common.GetVarInt62Len(uint64(frame.streamCount))
}

func getStreamsBlockedFrameSize(frame streamsBlockedFrame) int {
	return quicFrameTypeSize + common.GetVarInt62Len(uint64(frame.streamCount))
}

func getBlockedFrameSize(frame blockedFrame) int {
	if frame.streamID == getInvalidStreamID() {
		return quicFrameTypeSize + common.GetVarInt62Len(frame.offset)
	}
	return quicFrameTypeSize + common.GetVarInt62Len(frame.offset) + common.GetVarInt62Len(uint64(frame.streamID))
}

func getStopSendingFrameSize(frame stopSendingFrame) int {
	return quicFrameTypeSize + common.GetVarInt62Len(uint64(frame.streamID)) + common.GetVarInt62Len(frame.ietfErrorCode)
}

func getAckFrequencyFrameSize(frame *ackFrequencyFrame) int {
	return common.GetVarInt62Len(fAckFrequency) +
		common.GetVarInt62Len(frame.sequenceNumber) +
		common.GetVarInt62Len(frame.ackElicitingThreshold) +
		common.GetVarInt62Len(uint64(frame.requestedMaxAckDelay.Microseconds())) +
		common.GetVarInt62Len(frame.reorderingThreshold)
}

func getPathChallengeFrameSize() int {
	return quicFrameTypeSize + pathFrameBufferSize
}

func getPathResponseFrameSize() int {
	return quicFrameTypeSize + pathFrameBufferSize
}

func getRetransmittableControlFrameSize(frame *quicFrame) int {
	switch frame.typ {
	case framePing:
		return quicFrameTypeSize
	case frameRSTStream:
		return getRSTStreamFrameSize(frame.rstStreamFrame)
	case frameConnectionClose:
		return getConnectionCloseFrameSize(frame.connectionCloseFrame)
	case frameWindowUpdate:
		return getWindowUpdateFrameSize(frame.windowUpdateFrame)
	case frameBlocked:
		return getBlockedFrameSize(frame.blockedFrame)
	case frameNewConnectionID:
		return getNewConnectionIDFrameSize(frame.newConnectionIDFrame)
	case frameRetireConnectionID:
		return getRetireConnectionIDFrameSize(frame.retireConnectionIDFrame)
	case frameNewToken:
		return getNewTokenFrameSize(frame.newTokenFrame)
	case frameMaxStreams:
		return getMaxStreamsFrameSize(frame.maxStreamsFrame)
	case frameStreamsBlocked:
		return getStreamsBlockedFrameSize(frame.streamsBlockedFrame)
	case framePathResponse:
		return getPathResponseFrameSize()
	case framePathChallenge:
		return getPathChallengeFrameSize()
	case frameStopSending:
		return getStopSendingFrameSize(frame.stopSendingFrame)
	case frameHandshakeDone:
		return quicFrameTypeSize
	case frameAckFrequency:
		return getAckFrequencyFrameSize(frame.ackFrequencyFrame)
	case frameImmediateAck:
		return common.GetVarInt62Len(fImmediateAck)
	}
	return 0
}

func getNewConnectionIDFrameSize(frame *newConnectionIDFrame) int {
	return quicFrameTypeSize + common.GetVarInt62Len(frame.sequenceNumber) + common.GetVarInt62Len(frame.retirePriorTo) +
		connectionIDLengthSize + len(frame.connectionID) + len(frame.statelessResetToken)
}

func getRetireConnectionIDFrameSize(frame *retireConnectionIDFrame) int {
	return quicFrameTypeSize + common.GetVarInt62Len(frame.sequenceNumber)
}

func getNewTokenFrameSize(frame *newTokenFrame) int {
	return quicFrameTypeSize + common.GetVarInt62Len(uint64(len(frame.token))) + len(frame.token)
}

func (q *quicFramer) getSerializedFrameLength(frame *quicFrame, freeBytes int, firstFrame, lastFrame bool) int {
	if frame.typ == frameAck && frame.ackFrame == nil {
		q.raiseError(qInternalError)
		return 0
	}
	if frame.typ == framePadding {
		if frame.paddingFrame.numPaddingBytes == -1 {
			return freeBytes
		}
		if uint64(freeBytes) < uint64(frame.paddingFrame.numPaddingBytes) {
			return freeBytes
		}
		return int(frame.paddingFrame.numPaddingBytes)
	}
	frameLen := q.computeFrameLength(frame, lastFrame)
	if frameLen <= freeBytes {
		return frameLen
	}
	if !firstFrame {
		return 0
	}
	canTruncate := frame.typ == frameAck && freeBytes >= q.getMinAckFrameSize(frame.ackFrame)
	if canTruncate {
		return freeBytes
	}
	return 0
}

func (q *quicFramer) appendIETFFrames(frames []quicFrame, writer *dataWriter) int {
	for i := range frames {
		frame := &frames[i]
		lastFrameInPacket := i == len(frames)-1
		if !q.appendIETFFrameType(frame, lastFrameInPacket, writer) {
			return 0
		}
		switch frame.typ {
		case framePadding:
			if !q.appendPaddingFrame(frame.paddingFrame, writer) {
				return 0
			}
		case frameStream:
			if !q.appendIETFStreamFrame(frame.streamFrame, lastFrameInPacket, writer) {
				return 0
			}
		case frameAck:
			if !q.appendIETFAckFrameAndTypeByte(frame.ackFrame, writer) {
				return 0
			}
		case framePing:
			break
		case frameRSTStream:
			if !q.appendIETFResetStreamFrame(frame.rstStreamFrame, writer) {
				return 0
			}
		case frameConnectionClose:
			if !q.appendIETFConnectionCloseFrame(frame.connectionCloseFrame, writer) {
				return 0
			}
		case frameWindowUpdate:
			if frame.windowUpdateFrame.streamID == getInvalidStreamID() {
				if !q.appendMaxDataFrame(frame.windowUpdateFrame, writer) {
					return 0
				}
			} else {
				if !q.appendMaxStreamDataFrame(frame.windowUpdateFrame, writer) {
					return 0
				}
			}
		case frameBlocked:
			if !q.appendBlockedFrame(frame.blockedFrame, writer) {
				return 0
			}
		case frameMaxStreams:
			if !q.appendMaxStreamsFrame(frame.maxStreamsFrame, writer) {
				return 0
			}
		case frameStreamsBlocked:
			if !q.appendStreamsBlockedFrame(frame.streamsBlockedFrame, writer) {
				return 0
			}
		case frameNewConnectionID:
			if !q.appendNewConnectionIDFrame(frame.newConnectionIDFrame, writer) {
				return 0
			}
		case frameRetireConnectionID:
			if !q.appendRetireConnectionIDFrame(frame.retireConnectionIDFrame, writer) {
				return 0
			}
		case frameNewToken:
			if !q.appendNewTokenFrame(frame.newTokenFrame, writer) {
				return 0
			}
		case frameStopSending:
			if !q.appendStopSendingFrame(frame.stopSendingFrame, writer) {
				return 0
			}
		case framePathChallenge:
			if !q.appendPathChallengeFrame(frame.pathChallengeFrame, writer) {
				return 0
			}
		case framePathResponse:
			if !q.appendPathResponseFrame(frame.pathResponseFrame, writer) {
				return 0
			}
		case frameDatagram:
			if !q.appendDatagramFrameAndTypeByte(frame.datagramFrame, lastFrameInPacket, writer) {
				return 0
			}
		case frameCrypto:
			if !q.appendCryptoFrame(frame.cryptoFrame, writer) {
				return 0
			}
		case frameHandshakeDone:
			break
		case frameAckFrequency:
			if !q.appendAckFrequencyFrame(frame.ackFrequencyFrame, writer) {
				return 0
			}
		case frameImmediateAck:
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

func (q *quicFramer) computeFrameLength(frame *quicFrame, lastFrameInPacket bool) int {
	switch frame.typ {
	case frameStream:
		return getMinStreamFrameSize(frame.streamFrame.streamID, frame.streamFrame.offset,
			lastFrameInPacket, int(frame.streamFrame.dataLength)) + int(frame.streamFrame.dataLength)
	case frameCrypto:
		return getMinCryptoFrameSize(frame.cryptoFrame.offset, int(frame.cryptoFrame.dataLength)) + int(frame.cryptoFrame.dataLength)
	case frameAck:
		return q.getIETFAckFrameSize(frame.ackFrame)
	case frameDatagram:
		return getDatagramFrameSize(lastFrameInPacket, int(frame.datagramFrame.datagramLength))
	case framePadding:
		// GetSerializedFrameLength handles padding before dispatch.
		return 0
	default:
		return getRetransmittableControlFrameSize(frame)
	}
}

func (q *quicFramer) appendIETFFrameType(frame *quicFrame, lastFrameInPacket bool, writer *dataWriter) bool {
	// ACK and DATAGRAM write their own type together with the body.
	var typeByte uint64
	switch frame.typ {
	case framePadding:
		typeByte = fPadding
	case frameRSTStream:
		typeByte = fRSTStream
	case frameConnectionClose:
		if frame.connectionCloseFrame.Application {
			typeByte = fApplicationClose
		} else {
			typeByte = fConnectionClose
		}
	case frameWindowUpdate:
		if frame.windowUpdateFrame.streamID == getInvalidStreamID() {
			typeByte = fMaxData
		} else {
			typeByte = fMaxStreamData
		}
	case frameBlocked:
		if frame.blockedFrame.streamID == getInvalidStreamID() {
			typeByte = fDataBlocked
		} else {
			typeByte = fStreamDataBlocked
		}
	case framePing:
		typeByte = fPing
	case frameStream:
		typeByte = getIETFStreamFrameTypeByte(frame.streamFrame, lastFrameInPacket)
	case frameAck:
		return true
	case frameNewConnectionID:
		typeByte = fNewConnectionID
	case frameRetireConnectionID:
		typeByte = fRetireConnectionID
	case frameNewToken:
		typeByte = fNewToken
	case frameMaxStreams:
		if frame.maxStreamsFrame.unidirectional {
			typeByte = fMaxStreamsUnidirectional
		} else {
			typeByte = fMaxStreamsBidirectional
		}
	case frameStreamsBlocked:
		if frame.streamsBlockedFrame.unidirectional {
			typeByte = fStreamsBlockedUnidirectional
		} else {
			typeByte = fStreamsBlockedBidirectional
		}
	case framePathResponse:
		typeByte = fPathResponse
	case framePathChallenge:
		typeByte = fPathChallenge
	case frameStopSending:
		typeByte = fStopSending
	case frameDatagram:
		return true
	case frameCrypto:
		typeByte = fCrypto
	case frameHandshakeDone:
		typeByte = fHandshakeDone
	case frameAckFrequency:
		typeByte = fAckFrequency
	case frameImmediateAck:
		typeByte = fImmediateAck
	default:
		return false
	}
	return writer.WriteVarInt62(typeByte)
}

func (q *quicFramer) appendNewTokenFrame(frame *newTokenFrame, writer *dataWriter) bool {
	if !writer.WriteVarInt62(uint64(len(frame.token))) {
		q.detailedError = "Writing token length failed."
		return false
	}
	if !writer.WriteBytes(frame.token) {
		q.detailedError = "Writing token buffer failed."
		return false
	}
	return true
}

func (q *quicFramer) appendIETFStreamFrame(frame streamFrame, lastFrameInPacket bool, writer *dataWriter) bool {
	if !writer.WriteVarInt62(uint64(frame.streamID)) {
		q.detailedError = "Writing stream id failed."
		return false
	}
	if frame.offset != 0 {
		if !writer.WriteVarInt62(frame.offset) {
			q.detailedError = "Writing data offset failed."
			return false
		}
	}
	if !lastFrameInPacket {
		if !writer.WriteVarInt62(uint64(frame.dataLength)) {
			q.detailedError = "Writing data length failed."
			return false
		}
	}
	if frame.dataLength == 0 {
		return true
	}
	if q.dataProducer == nil {
		if int(frame.dataLength) > len(frame.dataBuffer) || !writer.WriteBytes(frame.dataBuffer[:frame.dataLength]) {
			q.detailedError = "Writing frame data failed."
			return false
		}
	} else {
		if q.dataProducer.writeStreamData(frame.streamID, frame.offset, uint64(frame.dataLength), writer) != writeSuccess {
			q.detailedError = "Writing frame data from producer failed."
			return false
		}
	}
	return true
}

func (q *quicFramer) appendCryptoFrame(frame *cryptoFrame, writer *dataWriter) bool {
	if !writer.WriteVarInt62(frame.offset) {
		q.detailedError = "Writing data offset failed."
		return false
	}
	if !writer.WriteVarInt62(uint64(frame.dataLength)) {
		q.detailedError = "Writing data length failed."
		return false
	}
	if q.dataProducer == nil {
		if frame.dataBuffer == nil || int(frame.dataLength) > len(frame.dataBuffer) || !writer.WriteBytes(frame.dataBuffer[:frame.dataLength]) {
			q.detailedError = "Writing frame data failed."
			return false
		}
	} else {
		if !q.dataProducer.writeCryptoData(frame.level, frame.offset, uint64(frame.dataLength), writer) {
			q.detailedError = "Writing frame data from producer failed."
			return false
		}
	}
	return true
}

func (q *quicFramer) appendAckFrequencyFrame(frame *ackFrequencyFrame, writer *dataWriter) bool {
	if !writer.WriteVarInt62(frame.sequenceNumber) {
		q.detailedError = "Writing sequence number failed."
		return false
	}
	if !writer.WriteVarInt62(frame.ackElicitingThreshold) {
		q.detailedError = "Writing packet tolerance failed."
		return false
	}
	if !writer.WriteVarInt62(uint64(frame.requestedMaxAckDelay.Microseconds())) {
		q.detailedError = "Writing max_ack_delay_us failed."
		return false
	}
	if !writer.WriteVarInt62(frame.reorderingThreshold) {
		q.detailedError = "Writing reordering_threshold failed."
		return false
	}
	return true
}

func (q *quicFramer) appendIETFAckFrameAndTypeByte(frame *ackFrame, writer *dataWriter) bool {
	sendECN := frame.ecnCounters != nil
	typ := selectAckFrameType(sendECN)
	ecnSize := 0
	if sendECN {
		ecnSize = ackECNCountSize(frame)
	}
	if !writer.WriteVarInt62(typ) {
		q.detailedError = "No room for frame-type"
		return false
	}
	largestAcked := largestAcked(frame)
	if !writer.WriteVarInt62(largestAcked) {
		q.detailedError = "No room for largest-acked in ack frame"
		return false
	}
	ackDelayTimeUS := uint64(maxVarInt)
	if frame.ackDelayTime != infiniteDuration {
		ackDelayTimeUS = uint64(frame.ackDelayTime.Microseconds()) >> q.localAckDelayExponent
	}
	if !writer.WriteVarInt62(ackDelayTimeUS) {
		q.detailedError = "No room for ack-delay in ack frame"
		return false
	}
	if frame.packets.empty() || frame.packets.max() != largestAcked {
		q.detailedError = "Malformed ack frame"
		return false
	}
	ackBlockCount := uint64(frame.packets.numIntervals() - 1)
	countWriter := newWriter(writer.BeginWrite(common.GetVarInt62Len(ackBlockCount)))
	if !writer.WriteVarInt62(ackBlockCount) {
		q.detailedError = "No room for ack block count in ack frame"
		return false
	}
	i := frame.packets.numIntervals() - 1
	if !writer.WriteVarInt62(frame.packets[i].length() - 1) {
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
		if writer.Remaining() < blockSize+minTailSize {
			break
		}
		if !writer.WriteVarInt62(gap) || !writer.WriteVarInt62(ackRange) {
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
		if !writer.WriteVarInt62(frame.ecnCounters.ect0) {
			q.detailedError = "No room for ect_0_count in ack frame"
			return false
		}
		if !writer.WriteVarInt62(frame.ecnCounters.ect1) {
			q.detailedError = "No room for ect_1_count in ack frame"
			return false
		}
		if !writer.WriteVarInt62(frame.ecnCounters.ce) {
			q.detailedError = "No room for ecn_ce_count in ack frame"
			return false
		}
	}
	return true
}

func (q *quicFramer) appendBlockedFrame(frame blockedFrame, writer *dataWriter) bool {
	if frame.streamID == getInvalidStreamID() {
		return q.appendDataBlockedFrame(frame, writer)
	}
	return q.appendStreamDataBlockedFrame(frame, writer)
}

func (q *quicFramer) appendPaddingFrame(frame paddingFrame, writer *dataWriter) bool {
	if frame.numPaddingBytes == 0 {
		return false
	}
	if frame.numPaddingBytes < 0 {
		writer.WritePadding()
		return true
	}
	return writer.WritePaddingBytes(int(frame.numPaddingBytes) - 1)
}

func (q *quicFramer) appendDatagramFrameAndTypeByte(frame *datagramFrame, lastFrameInPacket bool, writer *dataWriter) bool {
	typeByte := fExtensionDatagramV99
	if lastFrameInPacket {
		typeByte = fExtensionDatagramNoLengthV99
	}
	if !writer.WriteUInt8(uint8(typeByte)) {
		return false
	}
	if !lastFrameInPacket && !writer.WriteVarInt62(uint64(frame.datagramLength)) {
		return false
	}
	return writer.WriteBytes(frame.data)
}

func (q *quicFramer) appendIETFConnectionCloseFrame(frame *ConnectionError, writer *dataWriter) bool {
	if !writer.WriteVarInt62(frame.Code) {
		q.detailedError = "Can not write connection close frame error code"
		return false
	}
	if !frame.Application {
		if !writer.WriteVarInt62(frame.FrameType) {
			q.detailedError = "Writing frame type failed."
			return false
		}
	}
	finalErrorString := generateErrorString(frame.Reason, frame.internal)
	if !writer.WriteStringPieceVarInt62([]byte(truncateErrorString(finalErrorString))) {
		q.detailedError = "Can not write connection close phrase"
		return false
	}
	return true
}

func (q *quicFramer) appendPathChallengeFrame(frame pathChallengeFrame, writer *dataWriter) bool {
	if !writer.WriteBytes(frame.dataBuffer[:]) {
		q.detailedError = "Writing Path Challenge data failed."
		return false
	}
	return true
}

func (q *quicFramer) appendPathResponseFrame(frame pathResponseFrame, writer *dataWriter) bool {
	if !writer.WriteBytes(frame.dataBuffer[:]) {
		q.detailedError = "Writing Path Response data failed."
		return false
	}
	return true
}

func (q *quicFramer) appendIETFResetStreamFrame(frame *rstStreamFrame, writer *dataWriter) bool {
	if !writer.WriteVarInt62(uint64(frame.streamID)) {
		q.detailedError = "Writing reset-stream stream id failed."
		return false
	}
	if !writer.WriteVarInt62(frame.ietfErrorCode) {
		q.detailedError = "Writing reset-stream error code failed."
		return false
	}
	if !writer.WriteVarInt62(frame.byteOffset) {
		q.detailedError = "Writing reset-stream final-offset failed."
		return false
	}
	return true
}

func (q *quicFramer) appendStopSendingFrame(frame stopSendingFrame, writer *dataWriter) bool {
	if !writer.WriteVarInt62(uint64(frame.streamID)) {
		q.detailedError = "Can not write stop sending stream id"
		return false
	}
	if !writer.WriteVarInt62(frame.ietfErrorCode) {
		q.detailedError = "Can not write application error code"
		return false
	}
	return true
}

func (q *quicFramer) appendMaxDataFrame(frame windowUpdateFrame, writer *dataWriter) bool {
	if !writer.WriteVarInt62(frame.maxData) {
		q.detailedError = "Can not write MAX_DATA byte-offset"
		return false
	}
	return true
}

func (q *quicFramer) appendMaxStreamDataFrame(frame windowUpdateFrame, writer *dataWriter) bool {
	if !writer.WriteVarInt62(uint64(frame.streamID)) {
		q.detailedError = "Can not write MAX_STREAM_DATA stream id"
		return false
	}
	if !writer.WriteVarInt62(frame.maxData) {
		q.detailedError = "Can not write MAX_STREAM_DATA byte-offset"
		return false
	}
	return true
}

func (q *quicFramer) appendMaxStreamsFrame(frame maxStreamsFrame, writer *dataWriter) bool {
	if !writer.WriteVarInt62(uint64(frame.streamCount)) {
		q.detailedError = "Can not write MAX_STREAMS stream count"
		return false
	}
	return true
}

func (q *quicFramer) appendDataBlockedFrame(frame blockedFrame, writer *dataWriter) bool {
	if !writer.WriteVarInt62(frame.offset) {
		q.detailedError = "Can not write blocked offset."
		return false
	}
	return true
}

func (q *quicFramer) appendStreamDataBlockedFrame(frame blockedFrame, writer *dataWriter) bool {
	if !writer.WriteVarInt62(uint64(frame.streamID)) {
		q.detailedError = "Can not write stream blocked stream id."
		return false
	}
	if !writer.WriteVarInt62(frame.offset) {
		q.detailedError = "Can not write stream blocked offset."
		return false
	}
	return true
}

func (q *quicFramer) appendStreamsBlockedFrame(frame streamsBlockedFrame, writer *dataWriter) bool {
	if !writer.WriteVarInt62(uint64(frame.streamCount)) {
		q.detailedError = "Can not write STREAMS_BLOCKED stream count"
		return false
	}
	return true
}

func (q *quicFramer) appendNewConnectionIDFrame(frame *newConnectionIDFrame, writer *dataWriter) bool {
	if !writer.WriteVarInt62(frame.sequenceNumber) {
		q.detailedError = "Can not write New Connection ID sequence number"
		return false
	}
	if !writer.WriteVarInt62(frame.retirePriorTo) {
		q.detailedError = "Can not write New Connection ID retire_prior_to"
		return false
	}
	if !writer.writeLengthPrefixedConnectionID(frame.connectionID) {
		q.detailedError = "Can not write New Connection ID frame connection ID"
		return false
	}
	if !writer.WriteBytes(frame.statelessResetToken[:]) {
		q.detailedError = "Can not write New Connection ID Reset Token"
		return false
	}
	return true
}

func (q *quicFramer) appendRetireConnectionIDFrame(frame *retireConnectionIDFrame, writer *dataWriter) bool {
	if !writer.WriteVarInt62(frame.sequenceNumber) {
		q.detailedError = "Can not write Retire Connection ID sequence number"
		return false
	}
	return true
}

func getIETFStreamFrameTypeByte(frame streamFrame, lastFrameInPacket bool) uint64 {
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
