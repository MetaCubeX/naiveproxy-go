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
		stream.substreams[i].sequencer = newStreamSequencer()
	}
}

type cryptoSubstream struct {
	sequencer  streamSequencer
	sendBuffer streamSendBufferInlining
	middle     interval
}

func (stream *quicCryptoStream) onCryptoFrame(f quicFrame) error {
	level := stream.parser.session.lastReceivedPacketInfo.decryptedLevel
	if !stream.parser.isCryptoFrameExpectedForEncryptionLevel(level) {
		return newConnectionCloseFrame(qProtocolViolation, 0, fmt.Sprintf("CRYPTO_FRAME is unexpectedly received at level %s", level), fCrypto)
	}
	sequencer := &stream.substreams[getPacketNumberSpace(level)].sequencer
	available, err := sequencer.onCryptoFrame(f)
	if err != nil {
		return err
	}
	if available {
		if err := stream.onDataAvailableInSequencer(sequencer, level); err != nil {
			return err
		}
	}
	if sequencer.numBytesBuffered() > stream.parser.bufferSizeLimitForLevel(level) {
		return newConnectionCloseFrame(qFlowControlReceivedTooMuchData, 0, "Too much crypto data received", fCrypto)
	}
	return nil
}

func (stream *quicCryptoStream) onDataAvailableInSequencer(sequencer *streamSequencer, level encryptionLevel) error {
	for {
		data := sequencer.getReadableRegion()
		if len(data) == 0 {
			return nil
		}
		if err := stream.parser.HandleData(boringLevel(level), data); err != nil {
			return err
		}
		sequencer.markConsumed(uint64(len(data)))
		// TlsHandshaker::InputBytesRemaining always returns zero.
		if stream.parser.oneRTTKeysAvailable() {
			sequencer.releaseBufferIfEmpty()
		}
	}
}

func (stream *quicCryptoStream) writeCryptoData(level encryptionLevel, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	hadBufferedData := stream.hasBufferedCryptoFrames()
	sendBuffer := &stream.substreams[getPacketNumberSpace(level)].sendBuffer
	offset := sendBuffer.streamOffset
	sendBuffer.saveStreamData(data)
	if maxStreamLength-offset < uint64(len(data)) {
		return newConnectionCloseFrame(qInternalError, 0, "Writing too much crypto handshake data", stream.parser.session.framer.currentFrameType)
	}
	if hadBufferedData {
		return nil
	}
	// Write immediately inside a packet callback. A call made without a
	// packet scope (e.g. the first ClientHello) resumes on OnCanWrite.
	s := stream.parser.session
	var flusher *scopedPacketFlusher
	if s.creator.flusherAttached && (s.writer == nil || !s.writer.isWriteBlocked()) {
		nested := s.scopedPacketFlusher(nil, time.Now())
		flusher = &nested
	}
	bytesConsumed, _ := s.sendCryptoData(flusher, level, uint64(len(data)), offset, notRetransmission)
	if flusher != nil && flusher.err != nil {
		return flusher.err
	}
	sendBuffer.onStreamDataConsumed(bytesConsumed)
	return s.err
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
	substream.middle = interval{}
}

func (stream *quicCryptoStream) onCryptoFrameAcked(level encryptionLevel, frame frameRecord, _ time.Duration) bool {
	if stream.parser == nil {
		return false
	}
	newlyAckedLength, ok := stream.substreams[getPacketNumberSpace(level)].sendBuffer.onStreamDataAcked(frame.offset, frame.length)
	if !ok {
		stream.parser.session.fail(newConnectionCloseFrame(qInternalError, 0, "Trying to ack unsent crypto data.", stream.parser.session.framer.currentFrameType), false)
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

func (stream *quicCryptoStream) writePendingCryptoRetransmission(flusher *scopedPacketFlusher) {
	for space := initialData; space <= applicationData; space++ {
		sendBuffer := &stream.substreams[space].sendBuffer
		for sendBuffer.hasPendingRetransmission() {
			pending := sendBuffer.nextPendingRetransmission()
			bytesConsumed := stream.retransmitCryptoData(flusher, space, pending.offset, pending.length, handshakeRetransmission)
			if bytesConsumed < pending.length {
				flusher.conn.flusher.continuing = true
				return
			}
		}
	}
}

func (stream *quicCryptoStream) writeBufferedCryptoFrames(flusher *scopedPacketFlusher) {
	for space := initialData; space <= applicationData; space++ {
		substream := &stream.substreams[space]
		sendBuffer := &substream.sendBuffer
		dataLength := sendBuffer.streamOffset - sendBuffer.streamBytesWritten
		if dataLength == 0 {
			continue
		}
		level := stream.parser.getEncryptionLevelToSendCryptoDataOfSpace(space)
		bytesConsumed, _ := stream.parser.session.sendCryptoData(flusher, level, dataLength, sendBuffer.streamBytesWritten, notRetransmission)
		sendBuffer.onStreamDataConsumed(bytesConsumed)
		if bytesConsumed < dataLength {
			flusher.conn.flusher.continuing = true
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

func (stream *quicCryptoStream) onCryptoFrameLost(level encryptionLevel, cryptoFrame frameRecord) {
	stream.substreams[getPacketNumberSpace(level)].sendBuffer.onStreamDataLost(cryptoFrame.offset, cryptoFrame.length)
}

func (stream *quicCryptoStream) retransmitCryptoData(flusher *scopedPacketFlusher, space packetNumberSpace, offset, length uint64, typ transmissionType) uint64 {
	level := stream.parser.getEncryptionLevelToSendCryptoDataOfSpace(space)
	bytesConsumed, tailLength := stream.parser.session.sendCryptoData(flusher, level, length, offset, typ)
	sendBuffer := &stream.substreams[space].sendBuffer
	// MultiPacketChaosProtect can flush the first and last frames before
	// the middle. Retire just the two ranges carried in this datagram.
	sendBuffer.onStreamDataRetransmitted(offset, bytesConsumed-tailLength)
	if tailLength != 0 {
		sendBuffer.onStreamDataRetransmitted(offset+length-tailLength, tailLength)
	}
	return bytesConsumed
}

func (stream *quicCryptoStream) retransmitData(flusher *scopedPacketFlusher, level encryptionLevel, cryptoFrame frameRecord, typ transmissionType) bool {
	var retransmission intervalSet
	retransmission.add(cryptoFrame.offset, cryptoFrame.offset+cryptoFrame.length)
	sendBuffer := &stream.substreams[getPacketNumberSpace(level)].sendBuffer
	retransmission.differenceSet(sendBuffer.bytesAcked)
	if len(retransmission) == 0 {
		return true
	}
	for _, interval := range retransmission {
		retransmissionOffset := interval.lo
		retransmissionLength := interval.length()
		bytesConsumed := stream.retransmitCryptoData(flusher, getPacketNumberSpace(level), retransmissionOffset, retransmissionLength, typ)
		if bytesConsumed < retransmissionLength {
			return false
		}
	}
	return true
}

func (stream *quicCryptoStream) isFrameOutstanding(level encryptionLevel, offset, length uint64) bool {
	return stream.substreams[getPacketNumberSpace(level)].sendBuffer.isStreamDataOutstanding(offset, length)
}
