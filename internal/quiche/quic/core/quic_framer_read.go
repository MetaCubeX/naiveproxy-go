// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"fmt"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

func isIETFFrameTypeExpectedForEncryptionLevel(frameType uint64, level encryptionLevel) bool {
	switch level {
	case initial, handshake:
		return frameType == fCrypto || frameType == fAck || frameType == fAckECN ||
			frameType == fPing || frameType == fPadding || frameType == fConnectionClose
	case earlyData:
		return !(isIETFAckFrame(frameType) || frameType == fHandshakeDone || frameType == fNewToken ||
			frameType == fPathResponse || frameType == fRetireConnectionID)
	case application:
		return true
	}
	return false
}

func (q *quicFramer) processIETFFrameData(reader *dataReader, header *packetHeader, decryptedLevel encryptionLevel) bool {
	if reader.IsDoneReading() {
		q.detailedError = "Packet has no frames."
		return q.raiseError(qMissingPayload)
	}
	for !reader.IsDoneReading() {
		var frameType uint64
		encodedBytes := reader.BytesRemaining()
		if !reader.ReadVarInt62(&frameType) {
			q.detailedError = "Unable to read frame type."
			return q.raiseError(qInvalidFrameData)
		}
		if !isIETFFrameTypeExpectedForEncryptionLevel(frameType, decryptedLevel) {
			q.detailedError = fmt.Sprintf("IETF frame type %s is unexpected at encryption level %s", ietfFrameTypeString(frameType), decryptedLevel)
			return q.raiseError(qProtocolViolation)
		}
		q.previousFrameType = q.currentFrameType
		q.currentFrameType = frameType
		encodedBytes -= reader.BytesRemaining()
		if encodedBytes != common.GetVarInt62Len(frameType) {
			q.detailedError = "Frame type not minimally encoded."
			return q.raiseError(qProtocolViolation)
		}

		if isIETFStreamFrame(frameType) {
			var frame streamFrame
			if !q.processIETFStreamFrame(reader, frameType, &frame) {
				return q.raiseError(qInvalidStreamData)
			}
			if !q.visitor.onStreamFrame(frame) {
				return true
			}
		} else {
			switch frameType {
			case fPadding:
				var frame paddingFrame
				q.processPaddingFrame(reader, &frame)
				if !q.visitor.onPaddingFrame(frame) {
					return true
				}
			case fRSTStream:
				var frame rstStreamFrame
				if !q.processIETFResetStreamFrame(reader, &frame) {
					return q.raiseError(qInvalidRSTStreamData)
				}
				if !q.visitor.onRSTStreamFrame(frame) {
					return true
				}
			case fApplicationClose, fConnectionClose:
				var frame ConnectionError
				if !q.processIETFConnectionCloseFrame(reader, frameType == fApplicationClose, &frame) {
					return q.raiseError(qInvalidConnectionCloseData)
				}
				if !q.visitor.onConnectionCloseFrame(frame) {
					return true
				}
			case fMaxData:
				var frame windowUpdateFrame
				if !q.processMaxDataFrame(reader, &frame) {
					return q.raiseError(qInvalidMaxDataFrameData)
				}
				if !q.visitor.onWindowUpdateFrame(frame) {
					return true
				}
			case fMaxStreamData:
				var frame windowUpdateFrame
				if !q.processMaxStreamDataFrame(reader, &frame) {
					return q.raiseError(qInvalidMaxStreamDataFrameData)
				}
				if !q.visitor.onWindowUpdateFrame(frame) {
					return true
				}
			case fMaxStreamsBidirectional, fMaxStreamsUnidirectional:
				var frame maxStreamsFrame
				if !q.processMaxStreamsFrame(reader, &frame, frameType) {
					return q.raiseError(qMaxStreamsData)
				}
				if !q.visitor.onMaxStreamsFrame(frame) {
					return true
				}
			case fPing:
				var frame pingFrame
				if !q.visitor.onPingFrame(frame) {
					return true
				}
			case fDataBlocked:
				var frame blockedFrame
				if !q.processDataBlockedFrame(reader, &frame) {
					return q.raiseError(qInvalidBlockedData)
				}
				if !q.visitor.onBlockedFrame(frame) {
					return true
				}
			case fStreamDataBlocked:
				var frame blockedFrame
				if !q.processStreamDataBlockedFrame(reader, &frame) {
					return q.raiseError(qInvalidStreamBlockedData)
				}
				if !q.visitor.onBlockedFrame(frame) {
					return true
				}
			case fStreamsBlockedUnidirectional, fStreamsBlockedBidirectional:
				var frame streamsBlockedFrame
				if !q.processStreamsBlockedFrame(reader, &frame, frameType) {
					return q.raiseError(qStreamsBlockedData)
				}
				if !q.visitor.onStreamsBlockedFrame(frame) {
					return true
				}
			case fNewConnectionID:
				var frame newConnectionIDFrame
				if !q.processNewConnectionIDFrame(reader, &frame) {
					return q.raiseError(qInvalidNewConnectionIDData)
				}
				if !q.visitor.onNewConnectionIDFrame(frame) {
					return true
				}
			case fRetireConnectionID:
				var frame retireConnectionIDFrame
				if !q.processRetireConnectionIDFrame(reader, &frame) {
					return q.raiseError(qInvalidRetireConnectionIDData)
				}
				if !q.visitor.onRetireConnectionIDFrame(frame) {
					return true
				}
			case fNewToken:
				var frame newTokenFrame
				if !q.processNewTokenFrame(reader, &frame) {
					return q.raiseError(qInvalidNewToken)
				}
				if !q.visitor.onNewTokenFrame(frame) {
					return true
				}
			case fStopSending:
				var frame stopSendingFrame
				if !q.processStopSendingFrame(reader, &frame) {
					return q.raiseError(qInvalidStopSendingFrameData)
				}
				if !q.visitor.onStopSendingFrame(frame) {
					return true
				}
			case fAckReceiveTimestamps, fAckReceiveTimestampsECN:
				// The Naive client never advertises ACK receive timestamps.
				q.detailedError = "Unsupported frame type."
				return q.raiseError(qInvalidFrameData)
			case fAckECN, fAck:
				var frame ackFrame
				if !q.processIETFAckFrame(reader, frameType, &frame) {
					return q.raiseError(qInvalidAckData)
				}
			case fPathChallenge:
				var frame pathChallengeFrame
				if !q.processPathChallengeFrame(reader, &frame) {
					return q.raiseError(qInvalidPathChallengeData)
				}
				if !q.visitor.onPathChallengeFrame(frame) {
					return true
				}
			case fPathResponse:
				var frame pathResponseFrame
				if !q.processPathResponseFrame(reader, &frame) {
					return q.raiseError(qInvalidPathResponseData)
				}
				if !q.visitor.onPathResponseFrame(frame) {
					return true
				}
			case fExtensionDatagramNoLengthV99, fExtensionDatagramV99:
				var frame datagramFrame
				if !q.processDatagramFrame(reader, frameType == fExtensionDatagramNoLengthV99, &frame) {
					return q.raiseError(qInvalidDatagramData)
				}
				if !q.visitor.onDatagramFrame(frame) {
					return true
				}
			case fCrypto:
				var frame cryptoFrame
				if !q.processCryptoFrame(reader, header.getEncryptionLevel(), &frame) {
					return q.raiseError(qInvalidFrameData)
				}
				if !q.visitor.onCryptoFrame(frame) {
					return true
				}
			case fHandshakeDone:
				var frame handshakeDoneFrame
				if !q.visitor.onHandshakeDoneFrame(frame) {
					return true
				}
			case fAckFrequency:
				var frame ackFrequencyFrame
				if !q.processAckFrequencyFrame(reader, &frame) {
					return q.raiseError(qInvalidFrameData)
				}
				if !q.visitor.onAckFrequencyFrame(frame) {
					return true
				}
			case fImmediateAck:
				var frame immediateAckFrame
				if !q.visitor.onImmediateAckFrame(frame) {
					return true
				}
			case fResetStreamAt:
				q.detailedError = "RESET_STREAM_AT not enabled."
				return q.raiseError(qInvalidFrameData)
			default:
				q.detailedError = "Illegal frame type."
				return q.raiseError(qInvalidFrameData)
			}
		}
	}
	return true
}

const (
	ietfStreamFrameFinBit = 1
	ietfStreamFrameLenBit = 2
	ietfStreamFrameOffBit = 4
)

func (q *quicFramer) processIETFStreamFrame(r *dataReader, frameType uint64, frame *streamFrame) bool {
	if !q.readUint32FromVarInt62(r, fStream, &frame.streamID) {
		return false
	}
	if frameType&ietfStreamFrameOffBit != 0 {
		if !r.ReadVarInt62(&frame.offset) {
			q.detailedError = "Unable to read stream data offset."
			return false
		}
	} else {
		frame.offset = 0
	}

	if frameType&ietfStreamFrameLenBit != 0 {
		var length uint64
		if !r.ReadVarInt62(&length) {
			q.detailedError = "Unable to read stream data length."
			return false
		}
		if length > 65535 {
			q.detailedError = "Stream data length is too large."
			return false
		}
		frame.dataLength = uint16(length)
	} else {
		frame.dataLength = uint16(r.BytesRemaining())
	}
	frame.fin = frameType&ietfStreamFrameFinBit != 0
	if !r.ReadStringPiece(&frame.dataBuffer, uint64(frame.dataLength)) {
		q.detailedError = "Unable to read frame data."
		return false
	}
	return true
}

func (q *quicFramer) processCryptoFrame(r *dataReader, level encryptionLevel, frame *cryptoFrame) bool {
	frame.level = level
	if !r.ReadVarInt62(&frame.offset) {
		q.detailedError = "Unable to read crypto data offset."
		return false
	}
	var length uint64
	if !r.ReadVarInt62(&length) || length > 65535 {
		q.detailedError = "Invalid data length."
		return false
	}
	frame.dataLength = uint16(length)
	if !r.ReadStringPiece(&frame.dataBuffer, uint64(frame.dataLength)) {
		q.detailedError = "Unable to read frame data."
		return false
	}
	return true
}

func (q *quicFramer) processAckFrequencyFrame(r *dataReader, frame *ackFrequencyFrame) bool {
	if !r.ReadVarInt62(&frame.sequenceNumber) {
		q.detailedError = "Unable to read sequence number."
		return false
	}
	if !r.ReadVarInt62(&frame.ackElicitingThreshold) {
		q.detailedError = "Unable to read packet tolerance."
		return false
	}
	var maxAckDelayUS uint64
	if !r.ReadVarInt62(&maxAckDelayUS) {
		q.detailedError = "Unable to read max_ack_delay_us."
		return false
	}
	const maxAckDelayUSBound = 1 << 24
	if maxAckDelayUS > maxAckDelayUSBound {
		q.detailedError = "Invalid max_ack_delay_us."
		return false
	}
	frame.requestedMaxAckDelay = microseconds(int64(maxAckDelayUS))
	if !r.ReadVarInt62(&frame.reorderingThreshold) {
		q.detailedError = "Unable to read reordering_threshold."
		return false
	}
	return true
}

const infiniteDuration = time.Duration(1<<63 - 1)

func (q *quicFramer) processIETFAckFrame(r *dataReader, frameType uint64, ack *ackFrame) bool {
	var largestAcked uint64
	if !r.ReadVarInt62(&largestAcked) {
		q.detailedError = "Unable to read largest acked."
		return false
	}
	if largestAcked < firstSendingPacketNumber {
		q.detailedError = "Largest acked is 0."
		return false
	}
	ack.largestAcked = largestAcked
	var ackDelayTimeUS uint64
	if !r.ReadVarInt62(&ackDelayTimeUS) {
		q.detailedError = "Unable to read ack delay time."
		return false
	}
	// Go durations are in nanoseconds. Saturate before conversion as well
	// as at the upstream QUIC varint bound.
	if ackDelayTimeUS >= maxVarInt>>q.peerAckDelayExponent ||
		ackDelayTimeUS > uint64(infiniteDuration/time.Microsecond)>>q.peerAckDelayExponent {
		ack.ackDelayTime = infiniteDuration
	} else {
		ackDelayTimeUS <<= q.peerAckDelayExponent
		ack.ackDelayTime = microseconds(int64(ackDelayTimeUS))
	}
	if !q.visitor.onAckFrameStart(ack.largestAcked, ack.ackDelayTime) {
		q.detailedError = "Visitor suppresses further processing of ACK frame."
		return false
	}

	var ackBlockCount uint64
	if !r.ReadVarInt62(&ackBlockCount) {
		q.detailedError = "Unable to read ack block count."
		return false
	}
	var ackBlockValue uint64
	if !r.ReadVarInt62(&ackBlockValue) {
		q.detailedError = "Unable to read first ack block length."
		return false
	}
	blockHigh := largestAcked + 1
	blockLow := largestAcked - ackBlockValue
	if ackBlockValue+firstSendingPacketNumber > largestAcked {
		q.detailedError = fmt.Sprintf("Underflow with first ack block length %d largest acked is %d.", ackBlockValue+1, largestAcked)
		return false
	}
	if !q.visitor.onAckRange(blockLow, blockHigh) {
		q.detailedError = "Visitor suppresses further processing of ACK frame."
		return false
	}
	for ackBlockCount != 0 {
		var gapBlockValue uint64
		if !r.ReadVarInt62(&gapBlockValue) {
			q.detailedError = "Unable to read gap block value."
			return false
		}
		if gapBlockValue+2 > blockLow {
			q.detailedError = fmt.Sprintf("Underflow with gap block length %d previous ack block start is %d.", gapBlockValue+1, blockLow)
			return false
		}
		blockHigh = blockLow - 1 - gapBlockValue
		if !r.ReadVarInt62(&ackBlockValue) {
			q.detailedError = "Unable to read ack block value."
			return false
		}
		if ackBlockValue+firstSendingPacketNumber > blockHigh-1 {
			q.detailedError = fmt.Sprintf("Underflow with ack block length %d latest ack block end is %d.", ackBlockValue+1, blockHigh-1)
			return false
		}
		blockLow = blockHigh - 1 - ackBlockValue
		if !q.visitor.onAckRange(blockLow, blockHigh) {
			q.detailedError = "Visitor suppresses further processing of ACK frame."
			return false
		}
		ackBlockCount--
	}

	if ackHasECN(frameType) {
		ack.ecnCounters = new(ecnCounts)
		if !r.ReadVarInt62(&ack.ecnCounters.ect0) {
			q.detailedError = "Unable to read ack ect_0_count."
			return false
		}
		if !r.ReadVarInt62(&ack.ecnCounters.ect1) {
			q.detailedError = "Unable to read ack ect_1_count."
			return false
		}
		if !r.ReadVarInt62(&ack.ecnCounters.ce) {
			q.detailedError = "Unable to read ack ecn_ce_count."
			return false
		}
	}
	if !q.visitor.onAckFrameEnd(blockLow, ack.ecnCounters) {
		q.detailedError = "Error occurs when visitor finishes processing the ACK frame."
		return false
	}
	return true
}

func (q *quicFramer) processPaddingFrame(r *dataReader, frame *paddingFrame) {
	frame.numPaddingBytes = 1
	for !r.IsDoneReading() && r.PeekByte() == 0 {
		r.AdvancePos(1)
		frame.numPaddingBytes++
	}
}

func (q *quicFramer) processDatagramFrame(r *dataReader, noDatagramLength bool, frame *datagramFrame) bool {
	if noDatagramLength {
		remaining := r.ReadRemainingPayload()
		frame.datagramLength = uint16(len(remaining))
		frame.data = remaining[:frame.datagramLength:frame.datagramLength]
		return true
	}
	var n uint64
	if !r.ReadVarInt62(&n) {
		q.detailedError = "Unable to read datagram length"
		return false
	}
	var data []byte
	if !r.ReadStringPiece(&data, n) {
		q.detailedError = "Unable to read datagram data"
		return false
	}
	frame.datagramLength = uint16(n)
	frame.data = data[:frame.datagramLength:frame.datagramLength]
	return true
}

func (q *quicFramer) processNewTokenFrame(r *dataReader, frame *newTokenFrame) bool {
	var n uint64
	if !r.ReadVarInt62(&n) {
		q.detailedError = "Unable to read new token length."
		return false
	}
	if n > maxNewTokenTokenLength {
		q.detailedError = "Token length larger than maximum."
		return false
	}
	var data []byte
	if !r.ReadStringPiece(&data, n) {
		q.detailedError = "Unable to read new token data."
		return false
	}
	frame.token = bytes.Clone(data)
	return true
}

func (q *quicFramer) processIETFConnectionCloseFrame(r *dataReader, applicationClose bool, frame *ConnectionError) bool {
	frame.Application = applicationClose
	frame.Remote = true
	if !r.ReadVarInt62(&frame.Code) {
		q.detailedError = "Unable to read connection close error code."
		return false
	}
	if !frame.Application {
		if !r.ReadVarInt62(&frame.FrameType) {
			q.detailedError = "Unable to read connection close frame type."
			return false
		}
	}
	var phraseLength uint64
	if !r.ReadVarInt62(&phraseLength) {
		q.detailedError = "Unable to read connection close error details."
		return false
	}
	var phrase []byte
	if !r.ReadStringPiece(&phrase, phraseLength) {
		q.detailedError = "Unable to read connection close error details."
		return false
	}
	frame.Reason = string(phrase)
	maybeExtractQuicErrorCode(frame)
	return true
}

func (q *quicFramer) processPathChallengeFrame(r *dataReader, frame *pathChallengeFrame) bool {
	if !r.ReadBytes(frame.dataBuffer[:]) {
		q.detailedError = "Can not read path challenge data."
		return false
	}
	return true
}

func (q *quicFramer) processPathResponseFrame(r *dataReader, frame *pathResponseFrame) bool {
	if !r.ReadBytes(frame.dataBuffer[:]) {
		q.detailedError = "Can not read path response data."
		return false
	}
	return true
}

func (q *quicFramer) processIETFResetStreamFrame(r *dataReader, frame *rstStreamFrame) bool {
	if !q.readUint32FromVarInt62(r, fRSTStream, &frame.streamID) {
		return false
	}
	if !r.ReadVarInt62(&frame.ietfErrorCode) {
		q.detailedError = "Unable to read rst stream error code."
		return false
	}
	frame.errorCode = ietfResetStreamErrorCodeToRSTStreamErrorCode(frame.ietfErrorCode)
	if !r.ReadVarInt62(&frame.byteOffset) {
		q.detailedError = "Unable to read rst stream sent byte offset."
		return false
	}
	return true
}

func (q *quicFramer) processStopSendingFrame(r *dataReader, frame *stopSendingFrame) bool {
	if !q.readUint32FromVarInt62(r, fStopSending, &frame.streamID) {
		return false
	}
	if !r.ReadVarInt62(&frame.ietfErrorCode) {
		q.detailedError = "Unable to read stop sending application error code."
		return false
	}
	frame.errorCode = ietfResetStreamErrorCodeToRSTStreamErrorCode(frame.ietfErrorCode)
	return true
}

func (q *quicFramer) processMaxDataFrame(r *dataReader, frame *windowUpdateFrame) bool {
	frame.streamID = getInvalidStreamID()
	if !r.ReadVarInt62(&frame.maxData) {
		q.detailedError = "Can not read MAX_DATA byte-offset"
		return false
	}
	return true
}

func (q *quicFramer) processMaxStreamDataFrame(r *dataReader, frame *windowUpdateFrame) bool {
	if !q.readUint32FromVarInt62(r, fMaxStreamData, &frame.streamID) {
		return false
	}
	if !r.ReadVarInt62(&frame.maxData) {
		q.detailedError = "Can not read MAX_STREAM_DATA byte-count"
		return false
	}
	return true
}

func (q *quicFramer) processMaxStreamsFrame(r *dataReader, frame *maxStreamsFrame, frameType uint64) bool {
	if !q.readUint32FromVarInt62(r, frameType, &frame.streamCount) {
		return false
	}
	frame.unidirectional = frameType == fMaxStreamsUnidirectional
	return true
}

func (q *quicFramer) processDataBlockedFrame(r *dataReader, frame *blockedFrame) bool {
	frame.streamID = getInvalidStreamID()
	if !r.ReadVarInt62(&frame.offset) {
		q.detailedError = "Can not read blocked offset."
		return false
	}
	return true
}

func (q *quicFramer) processStreamDataBlockedFrame(r *dataReader, frame *blockedFrame) bool {
	if !q.readUint32FromVarInt62(r, fStreamDataBlocked, &frame.streamID) {
		return false
	}
	if !r.ReadVarInt62(&frame.offset) {
		q.detailedError = "Can not read stream blocked offset."
		return false
	}
	return true
}

func (q *quicFramer) processStreamsBlockedFrame(r *dataReader, frame *streamsBlockedFrame, frameType uint64) bool {
	if !q.readUint32FromVarInt62(r, frameType, &frame.streamCount) {
		return false
	}
	if frame.streamCount > getMaxStreamCount() {
		q.detailedError = "STREAMS_BLOCKED stream count exceeds implementation limit."
		return false
	}
	frame.unidirectional = frameType == fStreamsBlockedUnidirectional
	return true
}

func (q *quicFramer) processNewConnectionIDFrame(r *dataReader, frame *newConnectionIDFrame) bool {
	if !r.ReadVarInt62(&frame.sequenceNumber) {
		q.detailedError = "Unable to read new connection ID frame sequence number."
		return false
	}
	if !r.ReadVarInt62(&frame.retirePriorTo) {
		q.detailedError = "Unable to read new connection ID frame retire_prior_to."
		return false
	}
	if frame.retirePriorTo > frame.sequenceNumber {
		q.detailedError = "Retire_prior_to > sequence_number."
		return false
	}
	if !r.readLengthPrefixedConnectionID(&frame.connectionID) {
		q.detailedError = "Unable to read new connection ID frame connection id."
		return false
	}
	if frame.connectionID.isEmpty() {
		q.detailedError = "Connection IDs in NEW_CONNECTION_ID cannot be empty."
		return false
	}
	if !isConnectionIDValidForVersion(frame.connectionID, q.version) {
		q.detailedError = "Invalid new connection ID length for version."
		return false
	}
	if !r.ReadBytes(frame.statelessResetToken[:]) {
		q.detailedError = "Can not read new connection ID frame reset token."
		return false
	}
	return true
}

func (q *quicFramer) processRetireConnectionIDFrame(r *dataReader, frame *retireConnectionIDFrame) bool {
	if !r.ReadVarInt62(&frame.sequenceNumber) {
		q.detailedError = "Unable to read retire connection ID frame sequence number."
		return false
	}
	return true
}

func (q *quicFramer) readUint32FromVarInt62(reader *dataReader, typ uint64, id *uint32) bool {
	var tempUint64 uint64
	if !reader.ReadVarInt62(&tempUint64) {
		q.detailedError = "Unable to read " + ietfFrameTypeString(typ) + " frame stream id/count."
		return false
	}
	if tempUint64 > maxQuicStreamID {
		q.detailedError = "Stream id/count of " + ietfFrameTypeString(typ) + "frame is too large."
		return false
	}
	*id = uint32(tempUint64)
	return true
}
