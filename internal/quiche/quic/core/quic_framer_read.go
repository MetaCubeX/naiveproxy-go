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

func (q *quicFramer) processIETFFrameData(reader *dataReader, header *packetHeader, decryptedLevel encryptionLevel, visitor quicFramerVisitor) bool {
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
			frame := quicFrame{typ: frameStream}
			if !q.processIETFStreamFrame(reader, frameType, &frame) {
				return q.raiseError(qInvalidStreamData)
			}
			if !visitor.onStreamFrame(frame) {
				return true
			}
		} else {
			switch frameType {
			case fPadding:
				frame := quicFrame{typ: framePadding}
				q.processPaddingFrame(reader, &frame)
				if !visitor.onPaddingFrame(frame) {
					return true
				}
			case fRSTStream:
				frame := quicFrame{typ: frameRSTStream}
				if !q.processIETFResetStreamFrame(reader, &frame) {
					return q.raiseError(qInvalidRSTStreamData)
				}
				if !visitor.onRSTStreamFrame(frame) {
					return true
				}
			case fApplicationClose, fConnectionClose:
				frame := quicFrame{typ: frameConnectionClose}
				if !q.processIETFConnectionCloseFrame(reader, frameType == fApplicationClose, &frame) {
					return q.raiseError(qInvalidConnectionCloseData)
				}
				if !visitor.onConnectionCloseFrame(frame) {
					return true
				}
			case fMaxData:
				frame := quicFrame{typ: frameWindowUpdate}
				if !q.processMaxDataFrame(reader, &frame) {
					return q.raiseError(qInvalidMaxDataFrameData)
				}
				if !visitor.onWindowUpdateFrame(frame) {
					return true
				}
			case fMaxStreamData:
				frame := quicFrame{typ: frameWindowUpdate}
				if !q.processMaxStreamDataFrame(reader, &frame) {
					return q.raiseError(qInvalidMaxStreamDataFrameData)
				}
				if !visitor.onWindowUpdateFrame(frame) {
					return true
				}
			case fMaxStreamsBidirectional, fMaxStreamsUnidirectional:
				frame := quicFrame{typ: frameMaxStreams}
				if !q.processMaxStreamsFrame(reader, &frame, frameType) {
					return q.raiseError(qMaxStreamsData)
				}
				if !visitor.onMaxStreamsFrame(frame) {
					return true
				}
			case fPing:
				frame := quicFrame{typ: framePing}
				if !visitor.onPingFrame(frame) {
					return true
				}
			case fDataBlocked:
				frame := quicFrame{typ: frameBlocked}
				if !q.processDataBlockedFrame(reader, &frame) {
					return q.raiseError(qInvalidBlockedData)
				}
				if !visitor.onBlockedFrame(frame) {
					return true
				}
			case fStreamDataBlocked:
				frame := quicFrame{typ: frameBlocked}
				if !q.processStreamDataBlockedFrame(reader, &frame) {
					return q.raiseError(qInvalidStreamBlockedData)
				}
				if !visitor.onBlockedFrame(frame) {
					return true
				}
			case fStreamsBlockedUnidirectional, fStreamsBlockedBidirectional:
				frame := quicFrame{typ: frameStreamsBlocked}
				if !q.processStreamsBlockedFrame(reader, &frame, frameType) {
					return q.raiseError(qStreamsBlockedData)
				}
				if !visitor.onStreamsBlockedFrame(frame) {
					return true
				}
			case fNewConnectionID:
				frame := quicFrame{typ: frameNewConnectionID}
				if !q.processNewConnectionIDFrame(reader, &frame) {
					return q.raiseError(qInvalidNewConnectionIDData)
				}
				if !visitor.onNewConnectionIDFrame(frame) {
					return true
				}
			case fRetireConnectionID:
				frame := quicFrame{typ: frameRetireConnectionID}
				if !q.processRetireConnectionIDFrame(reader, &frame) {
					return q.raiseError(qInvalidRetireConnectionIDData)
				}
				if !visitor.onRetireConnectionIDFrame(frame) {
					return true
				}
			case fNewToken:
				frame := quicFrame{typ: frameNewToken}
				if !q.processNewTokenFrame(reader, &frame) {
					return q.raiseError(qInvalidNewToken)
				}
				if !visitor.onNewTokenFrame(frame) {
					return true
				}
			case fStopSending:
				frame := quicFrame{typ: frameStopSending}
				if !q.processStopSendingFrame(reader, &frame) {
					return q.raiseError(qInvalidStopSendingFrameData)
				}
				if !visitor.onStopSendingFrame(frame) {
					return true
				}
			case fAckReceiveTimestamps, fAckReceiveTimestampsECN:
				// The Naive client never advertises ACK receive timestamps.
				q.detailedError = "Unsupported frame type."
				return q.raiseError(qInvalidFrameData)
			case fAckECN, fAck:
				if !q.processIETFAckFrame(reader, frameType, visitor) {
					return q.raiseError(qInvalidAckData)
				}
			case fPathChallenge:
				frame := quicFrame{typ: framePathChallenge}
				if !q.processPathChallengeFrame(reader, &frame) {
					return q.raiseError(qInvalidPathChallengeData)
				}
				if !visitor.onPathChallengeFrame(frame) {
					return true
				}
			case fPathResponse:
				frame := quicFrame{typ: framePathResponse}
				if !q.processPathResponseFrame(reader, &frame) {
					return q.raiseError(qInvalidPathResponseData)
				}
				if !visitor.onPathResponseFrame(frame) {
					return true
				}
			case fExtensionDatagramNoLengthV99, fExtensionDatagramV99:
				frame := quicFrame{typ: frameDatagram}
				if !q.processDatagramFrame(reader, frameType == fExtensionDatagramNoLengthV99, &frame) {
					return q.raiseError(qInvalidDatagramData)
				}
				if !visitor.onDatagramFrame(frame) {
					return true
				}
			case fCrypto:
				frame := quicFrame{typ: frameCrypto}
				if !q.processCryptoFrame(reader, header.getEncryptionLevel(), &frame) {
					return q.raiseError(qInvalidFrameData)
				}
				if !visitor.onCryptoFrame(frame) {
					return true
				}
			case fHandshakeDone:
				frame := quicFrame{typ: frameHandshakeDone}
				if !visitor.onHandshakeDoneFrame(frame) {
					return true
				}
			case fAckFrequency:
				frame := quicFrame{typ: frameAckFrequency}
				if !q.processAckFrequencyFrame(reader, &frame) {
					return q.raiseError(qInvalidFrameData)
				}
				if !visitor.onAckFrequencyFrame(frame) {
					return true
				}
			case fImmediateAck:
				frame := quicFrame{typ: frameImmediateAck}
				if !visitor.onImmediateAckFrame(frame) {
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

func (q *quicFramer) processIETFStreamFrame(r *dataReader, frameType uint64, frame *quicFrame) bool {
	if !q.readUint32FromVarInt62(r, fStream, &frame.id) {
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
	if !r.ReadStringPiece(&frame.data, uint64(frame.dataLength)) {
		q.detailedError = "Unable to read frame data."
		return false
	}
	return true
}

func (q *quicFramer) processCryptoFrame(r *dataReader, level encryptionLevel, frame *quicFrame) bool {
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
	if !r.ReadStringPiece(&frame.data, uint64(frame.dataLength)) {
		q.detailedError = "Unable to read frame data."
		return false
	}
	return true
}

func (q *quicFramer) processAckFrequencyFrame(r *dataReader, frame *quicFrame) bool {
	a := new(ackFrequencyFrame)
	if !r.ReadVarInt62(&a.sequenceNumber) {
		q.detailedError = "Unable to read sequence number."
		return false
	}
	if !r.ReadVarInt62(&a.ackElicitingThreshold) {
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
	a.requestedMaxAckDelay = microseconds(int64(maxAckDelayUS))
	if !r.ReadVarInt62(&a.reorderingThreshold) {
		q.detailedError = "Unable to read reordering_threshold."
		return false
	}
	frame.frequency = a
	return true
}

const infiniteDuration = time.Duration(1<<63 - 1)

func (q *quicFramer) processIETFAckFrame(r *dataReader, frameType uint64, visitor quicFramerVisitor) bool {
	var ack ackFrame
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
	if !visitor.onAckFrameStart(ack.largestAcked, ack.ackDelayTime) {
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
	if !visitor.onAckRange(blockLow, blockHigh) {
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
		if !visitor.onAckRange(blockLow, blockHigh) {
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
	if !visitor.onAckFrameEnd(blockLow, ack.ecnCounters) {
		q.detailedError = "Error occurs when visitor finishes processing the ACK frame."
		return false
	}
	return true
}

func (q *quicFramer) processPaddingFrame(r *dataReader, frame *quicFrame) {
	frame.value = 1
	for !r.IsDoneReading() && r.PeekByte() == 0 {
		r.AdvancePos(1)
		frame.value++
	}
}

func (q *quicFramer) processDatagramFrame(r *dataReader, noDatagramLength bool, f *quicFrame) bool {
	if noDatagramLength {
		remaining := r.ReadRemainingPayload()
		f.dataLength = uint16(len(remaining))
		f.data = remaining[:f.dataLength:f.dataLength]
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
	f.dataLength = uint16(n)
	f.data = data[:f.dataLength:f.dataLength]
	return true
}

func (q *quicFramer) processNewTokenFrame(r *dataReader, f *quicFrame) bool {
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
	f.data = bytes.Clone(data)
	return true
}

func (q *quicFramer) processIETFConnectionCloseFrame(r *dataReader, applicationClose bool, frame *quicFrame) bool {
	e := &ConnectionError{Application: applicationClose, Remote: true}
	if !r.ReadVarInt62(&e.Code) {
		q.detailedError = "Unable to read connection close error code."
		return false
	}
	if !e.Application {
		if !r.ReadVarInt62(&e.FrameType) {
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
	e.Reason = string(phrase)
	maybeExtractQuicErrorCode(e)
	frame.close = e
	return true
}

func (q *quicFramer) processPathChallengeFrame(r *dataReader, frame *quicFrame) bool {
	var data [pathFrameBufferSize]byte
	if !r.ReadBytes(data[:]) {
		q.detailedError = "Can not read path challenge data."
		return false
	}
	frame.data = data[:]
	return true
}

func (q *quicFramer) processPathResponseFrame(r *dataReader, frame *quicFrame) bool {
	var data [pathFrameBufferSize]byte
	if !r.ReadBytes(data[:]) {
		q.detailedError = "Can not read path response data."
		return false
	}
	frame.data = data[:]
	return true
}

func (q *quicFramer) processIETFResetStreamFrame(r *dataReader, f *quicFrame) bool {
	if !q.readUint32FromVarInt62(r, fRSTStream, &f.id) {
		return false
	}
	if !r.ReadVarInt62(&f.value) {
		q.detailedError = "Unable to read rst stream error code."
		return false
	}
	f.resetCode = ietfResetStreamErrorCodeToRSTStreamErrorCode(f.value)
	if !r.ReadVarInt62(&f.offset) {
		q.detailedError = "Unable to read rst stream sent byte offset."
		return false
	}
	return true
}

func (q *quicFramer) processStopSendingFrame(r *dataReader, frame *quicFrame) bool {
	if !q.readUint32FromVarInt62(r, fStopSending, &frame.id) {
		return false
	}
	if !r.ReadVarInt62(&frame.value) {
		q.detailedError = "Unable to read stop sending application error code."
		return false
	}
	frame.resetCode = ietfResetStreamErrorCodeToRSTStreamErrorCode(frame.value)
	return true
}

func (q *quicFramer) processMaxDataFrame(r *dataReader, frame *quicFrame) bool {
	frame.id = invalidStreamID
	if !r.ReadVarInt62(&frame.offset) {
		q.detailedError = "Can not read MAX_DATA byte-offset"
		return false
	}
	return true
}

func (q *quicFramer) processMaxStreamDataFrame(r *dataReader, frame *quicFrame) bool {
	if !q.readUint32FromVarInt62(r, fMaxStreamData, &frame.id) {
		return false
	}
	if !r.ReadVarInt62(&frame.offset) {
		q.detailedError = "Can not read MAX_STREAM_DATA byte-count"
		return false
	}
	return true
}

func (q *quicFramer) processMaxStreamsFrame(r *dataReader, frame *quicFrame, frameType uint64) bool {
	if !q.readUint32FromVarInt62(r, frameType, &frame.streamCount) {
		return false
	}
	frame.unidirectional = frameType == fMaxStreamsUnidirectional
	return true
}

func (q *quicFramer) processDataBlockedFrame(r *dataReader, frame *quicFrame) bool {
	frame.id = invalidStreamID
	if !r.ReadVarInt62(&frame.offset) {
		q.detailedError = "Can not read blocked offset."
		return false
	}
	return true
}

func (q *quicFramer) processStreamDataBlockedFrame(r *dataReader, frame *quicFrame) bool {
	if !q.readUint32FromVarInt62(r, fStreamDataBlocked, &frame.id) {
		return false
	}
	if !r.ReadVarInt62(&frame.offset) {
		q.detailedError = "Can not read stream blocked offset."
		return false
	}
	return true
}

func (q *quicFramer) processStreamsBlockedFrame(r *dataReader, frame *quicFrame, frameType uint64) bool {
	if !q.readUint32FromVarInt62(r, frameType, &frame.streamCount) {
		return false
	}
	if frame.streamCount > maxStreamCount {
		q.detailedError = "STREAMS_BLOCKED stream count exceeds implementation limit."
		return false
	}
	frame.unidirectional = frameType == fStreamsBlockedUnidirectional
	return true
}

func (q *quicFramer) processNewConnectionIDFrame(r *dataReader, f *quicFrame) bool {
	c := new(newConnectionIDFrame)
	if !r.ReadVarInt62(&c.sequenceNumber) {
		q.detailedError = "Unable to read new connection ID frame sequence number."
		return false
	}
	if !r.ReadVarInt62(&c.retirePriorTo) {
		q.detailedError = "Unable to read new connection ID frame retire_prior_to."
		return false
	}
	if c.retirePriorTo > c.sequenceNumber {
		q.detailedError = "Retire_prior_to > sequence_number."
		return false
	}
	if !r.readLengthPrefixedConnectionID(&c.connectionID) {
		q.detailedError = "Unable to read new connection ID frame connection id."
		return false
	}
	if c.connectionID.isEmpty() {
		q.detailedError = "Connection IDs in NEW_CONNECTION_ID cannot be empty."
		return false
	}
	if !isConnectionIDValidForVersion(c.connectionID, q.version) {
		q.detailedError = "Invalid new connection ID length for version."
		return false
	}
	if !r.ReadBytes(c.statelessResetToken[:]) {
		q.detailedError = "Can not read new connection ID frame reset token."
		return false
	}
	f.newID = c
	return true
}

func (q *quicFramer) processRetireConnectionIDFrame(r *dataReader, frame *quicFrame) bool {
	if !r.ReadVarInt62(&frame.value) {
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
