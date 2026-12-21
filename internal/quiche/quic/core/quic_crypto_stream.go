// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_crypto_stream.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"time"
)

type quicCryptoStream struct {
	substreams [spaceCount]cryptoSubstream
	parser     *TLSClientHandshaker
}

func (stream *quicCryptoStream) initialize(parser *TLSClientHandshaker) {
	stream.parser = parser
	for i := range stream.substreams {
		stream.substreams[i].sequencer = newStreamSequencer(stream)
	}
}

type cryptoSubstream struct {
	sequencer  streamSequencer
	sendBuffer streamSendBufferInlining
}

func (stream *quicCryptoStream) onCryptoFrame(f quicFrame) {
	level := stream.parser.session.lastReceivedPacketInfo.decryptedLevel
	if !stream.parser.isCryptoFrameExpectedForEncryptionLevel(level) {
		stream.onUnrecoverableError(qProtocolViolation, fmt.Sprintf("CRYPTO_FRAME is unexpectedly received at level %s", level))
		return
	}
	sequencer := &stream.substreams[getPacketNumberSpace(level)].sequencer
	sequencer.onCryptoFrame(f)
	if sequencer.numBytesBuffered() > stream.parser.bufferSizeLimitForLevel(level) {
		stream.onUnrecoverableError(qFlowControlReceivedTooMuchData, "Too much crypto data received")
	}
}

func (stream *quicCryptoStream) onUnrecoverableError(code QuicErrorCode, details string) {
	stream.parser.session.onStreamError(code, details)
}

// CRYPTO frames have no FIN, reset or flow-control credit.
func (stream *quicCryptoStream) ID() uint64                      { return maxQuicStreamID }
func (stream *quicCryptoStream) onFinRead()                      {}
func (stream *quicCryptoStream) ResetWithError(ResetStreamError) {}
func (stream *quicCryptoStream) addBytesConsumed(uint64)         {}

func (stream *quicCryptoStream) OnDataAvailable() {
	level := stream.parser.session.lastReceivedPacketInfo.decryptedLevel
	stream.onDataAvailableInSequencer(&stream.substreams[getPacketNumberSpace(level)].sequencer, level)
}

func (stream *quicCryptoStream) onDataAvailableInSequencer(sequencer *streamSequencer, level encryptionLevel) {
	for {
		data := sequencer.GetReadableRegion()
		if len(data) == 0 {
			return
		}
		if !stream.parser.ProcessInput(data, level) {
			stream.parser.session.closeWithError(stream.parser.parserError, sendConnectionClosePacket)
			return
		}
		sequencer.MarkConsumed(uint64(len(data)))
		// TlsHandshaker::InputBytesRemaining always returns zero.
		if stream.parser.oneRTTKeysAvailable() {
			sequencer.releaseBufferIfEmpty()
		}
	}
}

func (stream *quicCryptoStream) writeCryptoData(level encryptionLevel, data []byte) {
	if len(data) == 0 {
		return
	}
	hadBufferedData := stream.hasBufferedCryptoFrames()
	sendBuffer := &stream.substreams[getPacketNumberSpace(level)].sendBuffer
	offset := sendBuffer.streamOffset
	sendBuffer.saveStreamData(data)
	if maxStreamLength-offset < uint64(len(data)) {
		stream.onUnrecoverableError(qInternalError, "Writing too much crypto handshake data")
		return
	}
	if hadBufferedData {
		return
	}
	s := stream.parser.session
	bytesConsumed := s.sendCryptoData(level, uint64(len(data)), offset, notRetransmission)
	sendBuffer.onStreamDataConsumed(bytesConsumed)
}

func (stream *quicCryptoStream) neuterStreamDataOfEncryptionLevel(level encryptionLevel) {
	substream := &stream.substreams[getPacketNumberSpace(level)]
	sendBuffer := &substream.sendBuffer
	// OnStreamDataAcked mutates bytesAcked. Traverse the complement of
	// the original intervals, including ranges queued for retransmission.
	toAck := sendBuffer.bytesAcked
	toAck.complement(0, sendBuffer.streamOffset)
	for _, span := range toAck {
		sendBuffer.onStreamDataAcked(span.lo, span.length())
	}
}

func (stream *quicCryptoStream) onCryptoFrameAcked(frame quicFrame, _ time.Duration) bool {
	if stream.parser == nil {
		return false
	}
	newlyAckedLength, ok := stream.substreams[getPacketNumberSpace(frame.level)].sendBuffer.onStreamDataAcked(frame.offset, uint64(frame.dataLength))
	if !ok {
		stream.parser.session.onStreamError(qInternalError, "Trying to ack unsent crypto data.")
		return false
	}
	return newlyAckedLength > 0
}

func (stream *quicCryptoStream) hasPendingCryptoRetransmission() bool {
	for i := range stream.substreams {
		if stream.substreams[i].sendBuffer.hasPendingRetransmission() {
			return true
		}
	}
	return false
}

func (stream *quicCryptoStream) writePendingCryptoRetransmission() {
	for space := initialData; space <= applicationData; space++ {
		sendBuffer := &stream.substreams[space].sendBuffer
		for sendBuffer.hasPendingRetransmission() {
			pending := sendBuffer.nextPendingRetransmission()
			level := stream.parser.getEncryptionLevelToSendCryptoDataOfSpace(space)
			bytesConsumed := stream.parser.session.sendCryptoData(level, pending.length, pending.offset, handshakeRetransmission)
			sendBuffer.onStreamDataRetransmitted(pending.offset, bytesConsumed)
			if bytesConsumed < pending.length {
				return
			}
		}
	}
}

func (stream *quicCryptoStream) writeBufferedCryptoFrames() {
	for space := initialData; space <= applicationData; space++ {
		substream := &stream.substreams[space]
		sendBuffer := &substream.sendBuffer
		dataLength := sendBuffer.streamOffset - sendBuffer.streamBytesWritten
		if dataLength == 0 {
			continue
		}
		level := stream.parser.getEncryptionLevelToSendCryptoDataOfSpace(space)
		bytesConsumed := stream.parser.session.sendCryptoData(level, dataLength, sendBuffer.streamBytesWritten, notRetransmission)
		sendBuffer.onStreamDataConsumed(bytesConsumed)
		if bytesConsumed < dataLength {
			break
		}
	}
}

func (stream *quicCryptoStream) hasBufferedCryptoFrames() bool {
	for i := range stream.substreams {
		sendBuffer := &stream.substreams[i].sendBuffer
		if sendBuffer.streamOffset > sendBuffer.streamBytesWritten {
			return true
		}
	}
	return false
}

func (stream *quicCryptoStream) writeCryptoFrame(level encryptionLevel, offset, dataLength uint64, writer *dataWriter) bool {
	return stream.substreams[getPacketNumberSpace(level)].sendBuffer.writeStreamData(offset, dataLength, writer)
}

func (stream *quicCryptoStream) onCryptoFrameLost(cryptoFrame quicFrame) {
	if stream.parser == nil {
		return
	}
	stream.substreams[getPacketNumberSpace(cryptoFrame.level)].sendBuffer.onStreamDataLost(cryptoFrame.offset, uint64(cryptoFrame.dataLength))
}

func (stream *quicCryptoStream) retransmitData(cryptoFrame quicFrame, typ transmissionType) bool {
	if stream.parser == nil {
		return false
	}
	var retransmission intervalSet
	retransmission.add(cryptoFrame.offset, cryptoFrame.offset+uint64(cryptoFrame.dataLength))
	sendBuffer := &stream.substreams[getPacketNumberSpace(cryptoFrame.level)].sendBuffer
	retransmission.differenceSet(sendBuffer.bytesAcked)
	if len(retransmission) == 0 {
		return true
	}
	for _, interval := range retransmission {
		retransmissionOffset := interval.lo
		retransmissionLength := interval.length()
		retransmissionEncryptionLevel := stream.parser.getEncryptionLevelToSendCryptoDataOfSpace(getPacketNumberSpace(cryptoFrame.level))
		bytesConsumed := stream.parser.session.sendCryptoData(retransmissionEncryptionLevel, retransmissionLength, retransmissionOffset, typ)
		sendBuffer.onStreamDataRetransmitted(retransmissionOffset, bytesConsumed)
		if bytesConsumed < retransmissionLength {
			return false
		}
	}
	return true
}

func (stream *quicCryptoStream) isFrameOutstanding(level encryptionLevel, offset, length uint64) bool {
	return stream.substreams[getPacketNumberSpace(level)].sendBuffer.isStreamDataOutstanding(offset, length)
}

func (stream *quicCryptoStream) isWaitingForAcks() bool {
	for i := range stream.substreams {
		if stream.substreams[i].sendBuffer.streamBytesOutstanding != 0 {
			return true
		}
	}
	return false
}
