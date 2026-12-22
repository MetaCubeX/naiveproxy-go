// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_crypto_stream.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"time"
)

// The substreams belong to QuicCryptoStream. Its methods use the complete
// client stream so calls to the embedded TLS handshaker dispatch directly.
type quicCryptoStream struct {
	// Only the server calls ResetCryptoSubstreams. These three spaces
	// live as long as the client session.
	substreams [spaceCount]cryptoSubstream

	pendingInitialCrypto interval
}

func (stream *quicCryptoClientStream) initialize() {
	for i := range stream.substreams {
		stream.substreams[i].sequencer = newStreamSequencer(stream)
	}
}

type cryptoSubstream struct {
	sequencer  streamSequencer
	sendBuffer streamSendBufferInlining
}

// CRYPTO frames have no FIN, reset or flow-control credit.
func (stream *quicCryptoClientStream) ID() uint32 { return getInvalidStreamID() }

func (stream *quicCryptoClientStream) onFinRead()                      {}
func (stream *quicCryptoClientStream) ResetWithError(ResetStreamError) {}

func (stream *quicCryptoClientStream) addBytesConsumed(uint64) {}

func (stream *quicCryptoClientStream) onCryptoFrame(f cryptoFrame) {
	level := stream.session.lastReceivedPacketInfo.decryptedLevel
	if !stream.isCryptoFrameExpectedForEncryptionLevel(level) {
		stream.onUnrecoverableError(qProtocolViolation, fmt.Sprintf("CRYPTO_FRAME is unexpectedly received at level %s", level))
		return
	}
	sequencer := &stream.substreams[getPacketNumberSpace(level)].sequencer
	sequencer.onCryptoFrame(f)
	if sequencer.numBytesBuffered() > stream.bufferSizeLimitForLevel(level) {
		stream.onUnrecoverableError(qFlowControlReceivedTooMuchData, "Too much crypto data received")
	}
}

func (stream *quicCryptoClientStream) onUnrecoverableError(code QuicErrorCode, details string) {
	stream.session.onStreamError(code, details)
}

// The TLS overload carries the IETF error code and the underlying Go
// error through the stream delegate to CloseConnection.
func (stream *quicCryptoClientStream) onUnrecoverableCryptoError(frame *ConnectionError) {
	stream.session.onStreamErrorWithDetails(frame)
}

func (stream *quicCryptoClientStream) OnDataAvailable() {
	level := stream.session.lastReceivedPacketInfo.decryptedLevel
	stream.onDataAvailableInSequencer(&stream.substreams[getPacketNumberSpace(level)].sequencer, level)
}

func (stream *quicCryptoClientStream) onDataAvailableInSequencer(sequencer *streamSequencer, level encryptionLevel) {
	for {
		data := sequencer.GetReadableRegion()
		if len(data) == 0 {
			return
		}
		if !stream.ProcessInput(data, level) {
			stream.onUnrecoverableCryptoError(stream.parserError)
			return
		}
		sequencer.MarkConsumed(uint64(len(data)))
		// TlsHandshaker::InputBytesRemaining always returns zero.
		if stream.oneRTTKeysAvailable() {
			sequencer.releaseBufferIfEmpty()
		}
	}
}

func (stream *quicCryptoClientStream) writeCryptoData(level encryptionLevel, data []byte) {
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
	bytesConsumed := stream.sendCryptoData(level, uint64(len(data)), offset, notRetransmission)
	sendBuffer.onStreamDataConsumed(bytesConsumed)
}

// MultiPacketChaosProtect puts both ends of the ClientHello in the
// first packet. A blocked writer can leave the middle unsent. Only this
// stream needs to translate the byte count back to a CRYPTO offset.
func (stream *quicCryptoClientStream) sendCryptoData(level encryptionLevel, length, offset uint64, typ transmissionType) uint64 {
	s := stream.session
	if level == initial && typ == notRetransmission && !stream.pendingInitialCrypto.empty() {
		gap := &stream.pendingInitialCrypto
		n, _ := s.sendCryptoData(level, gap.length(), gap.lo, typ)
		gap.lo += n
		return n
	}
	n, gap := s.sendCryptoData(level, length, offset, typ)
	if gap.empty() {
		return n
	}
	if typ == notRetransmission {
		stream.pendingInitialCrypto = gap
		return n
	}
	// Retry may have merged the two ranges. Retire the suffix here
	// and return the contiguous prefix to OnStreamDataRetransmitted.
	stream.substreams[initialData].sendBuffer.onStreamDataRetransmitted(gap.hi, offset+length-gap.hi)
	return gap.lo - offset
}

func (stream *quicCryptoClientStream) onCryptoFrameAcked(frame cryptoFrame, _ time.Duration) bool {
	newlyAckedLength, ok := stream.substreams[getPacketNumberSpace(frame.level)].sendBuffer.onStreamDataAcked(frame.offset, uint64(frame.dataLength))
	if !ok {
		stream.onUnrecoverableError(qInternalError, "Trying to ack unsent crypto data.")
		return false
	}
	return newlyAckedLength > 0
}

func (stream *quicCryptoClientStream) neuterUnencryptedStreamData() {
	stream.neuterStreamDataOfEncryptionLevel(initial)
}

func (stream *quicCryptoClientStream) neuterStreamDataOfEncryptionLevel(level encryptionLevel) {
	if level == initial {
		stream.pendingInitialCrypto = interval{}
	}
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

func (stream *quicCryptoClientStream) hasPendingCryptoRetransmission() bool {
	for i := range stream.substreams {
		if stream.substreams[i].sendBuffer.hasPendingRetransmission() {
			return true
		}
	}
	return false
}

func (stream *quicCryptoClientStream) writePendingCryptoRetransmission() {
	for space := initialData; space <= applicationData; space++ {
		sendBuffer := &stream.substreams[space].sendBuffer
		for sendBuffer.hasPendingRetransmission() {
			pending := sendBuffer.nextPendingRetransmission()
			level := stream.getEncryptionLevelToSendCryptoDataOfSpace(space)
			bytesConsumed := stream.sendCryptoData(level, pending.length, pending.offset, handshakeRetransmission)
			sendBuffer.onStreamDataRetransmitted(pending.offset, bytesConsumed)
			if bytesConsumed < pending.length {
				return
			}
		}
	}
}

func (stream *quicCryptoClientStream) writeCryptoFrame(level encryptionLevel, offset, dataLength uint64, writer *dataWriter) bool {
	return stream.substreams[getPacketNumberSpace(level)].sendBuffer.writeStreamData(offset, dataLength, writer)
}

func (stream *quicCryptoClientStream) onCryptoFrameLost(cryptoFrame cryptoFrame) {
	stream.substreams[getPacketNumberSpace(cryptoFrame.level)].sendBuffer.onStreamDataLost(cryptoFrame.offset, uint64(cryptoFrame.dataLength))
}

func (stream *quicCryptoClientStream) retransmitData(cryptoFrame cryptoFrame, typ transmissionType) bool {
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
		retransmissionEncryptionLevel := stream.getEncryptionLevelToSendCryptoDataOfSpace(getPacketNumberSpace(cryptoFrame.level))
		bytesConsumed := stream.sendCryptoData(retransmissionEncryptionLevel, retransmissionLength, retransmissionOffset, typ)
		sendBuffer.onStreamDataRetransmitted(retransmissionOffset, bytesConsumed)
		if bytesConsumed < retransmissionLength {
			return false
		}
	}
	return true
}

func (stream *quicCryptoClientStream) writeBufferedCryptoFrames() {
	for space := initialData; space <= applicationData; space++ {
		substream := &stream.substreams[space]
		sendBuffer := &substream.sendBuffer
		dataLength := sendBuffer.streamOffset - sendBuffer.streamBytesWritten
		if dataLength == 0 {
			continue
		}
		level := stream.getEncryptionLevelToSendCryptoDataOfSpace(space)
		bytesConsumed := stream.sendCryptoData(level, dataLength, sendBuffer.streamBytesWritten, notRetransmission)
		sendBuffer.onStreamDataConsumed(bytesConsumed)
		if bytesConsumed < dataLength {
			break
		}
	}
}

func (stream *quicCryptoClientStream) hasBufferedCryptoFrames() bool {
	for i := range stream.substreams {
		sendBuffer := &stream.substreams[i].sendBuffer
		if sendBuffer.streamOffset > sendBuffer.streamBytesWritten {
			return true
		}
	}
	return false
}

func (stream *quicCryptoClientStream) isFrameOutstanding(level encryptionLevel, offset, length uint64) bool {
	return stream.substreams[getPacketNumberSpace(level)].sendBuffer.isStreamDataOutstanding(offset, length)
}

func (stream *quicCryptoClientStream) isWaitingForAcks() bool {
	for i := range stream.substreams {
		if stream.substreams[i].sendBuffer.streamBytesOutstanding != 0 {
			return true
		}
	}
	return false
}
