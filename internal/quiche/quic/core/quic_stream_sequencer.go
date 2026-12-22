// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_stream_sequencer.cc in NaiveProxy v154.0.8037.49-5.

package core

import "fmt"

// StreamInterface in quic_stream_sequencer.h. All callbacks run inline
// on the connection's network sequence.
type sequencedStream interface {
	ID() uint32
	OnDataAvailable()
	onUnrecoverableError(QuicErrorCode, string)
	onFinRead()
	addBytesConsumed(uint64)
	ResetWithError(ResetStreamError)
}

type streamSequencer struct {
	stream                     sequencedStream
	bufferedFrames             streamSequencerBuffer
	highestOffset              uint64
	closeOffset                uint64
	reliableOffset             uint64
	blocked                    bool
	numFramesReceived          int32
	numDuplicateFramesReceived int32
	ignoreReadData             bool
	levelTriggered             bool
}

func newStreamSequencer(stream sequencedStream) streamSequencer {
	return streamSequencer{
		stream:         stream,
		bufferedFrames: newStreamSequencerBuffer(streamReceiveWindowLimit),
		closeOffset:    ^uint64(0),
	}
}

func (s *streamSequencer) onStreamFrame(frame streamFrame) {
	s.numFramesReceived++
	byteOffset := frame.offset
	dataLen := frame.dataLength
	if frame.fin && (!s.closeStreamAtOffset(frame.offset+uint64(dataLen)) || dataLen == 0) {
		return
	}
	if dataLen == 0 {
		return
	}
	s.onFrameData(byteOffset, frame.dataBuffer[:dataLen])
}

func (s *streamSequencer) onCryptoFrame(frame cryptoFrame) {
	s.numFramesReceived++
	if frame.dataLength == 0 {
		return
	}
	s.onFrameData(frame.offset, frame.dataBuffer[:frame.dataLength])
}

func (s *streamSequencer) onReliableReset(reliableSize uint64) {
	s.reliableOffset = reliableSize
}

func (s *streamSequencer) onFrameData(byteOffset uint64, dataBuffer []byte) {
	s.highestOffset = max(s.highestOffset, byteOffset+uint64(len(dataBuffer)))
	previousReadableBytes := s.bufferedFrames.readableBytes()
	bytesWritten, result, errorDetails := s.bufferedFrames.onStreamData(byteOffset, dataBuffer)
	if result != qNoError {
		details := fmt.Sprintf("Stream %d: %s: %s", s.stream.ID(), quicErrorCodeToString(result), errorDetails)
		s.stream.onUnrecoverableError(result, details)
		return
	}
	if bytesWritten == 0 {
		s.numDuplicateFramesReceived++
		return
	}
	if s.blocked {
		return
	}
	if s.levelTriggered {
		if s.bufferedFrames.readableBytes() > previousReadableBytes {
			if s.ignoreReadData {
				s.flushBufferedFrames()
			} else {
				s.stream.OnDataAvailable()
			}
		}
		return
	}
	streamUnblocked := previousReadableBytes == 0 && s.bufferedFrames.readableBytes() > 0
	if streamUnblocked {
		if s.ignoreReadData {
			s.flushBufferedFrames()
		} else {
			s.stream.OnDataAvailable()
		}
	}
}

func (s *streamSequencer) closeStreamAtOffset(offset uint64) bool {
	if s.closeOffset != ^uint64(0) && offset != s.closeOffset {
		s.stream.onUnrecoverableError(qStreamSequencerInvalidState, fmt.Sprintf("Stream %d received new final offset: %d, which is different from close offset: %d", s.stream.ID(), offset, s.closeOffset))
		return false
	}
	if offset < s.highestOffset {
		s.stream.onUnrecoverableError(qStreamSequencerInvalidState, fmt.Sprintf("Stream %d received fin with offset: %d, which reduces current highest offset: %d", s.stream.ID(), offset, s.highestOffset))
		return false
	}
	if offset < s.reliableOffset {
		s.stream.onUnrecoverableError(qStreamMultipleOffset, fmt.Sprintf("Stream %d received fin with offset: %d, which reduces current reliable offset: %d", s.stream.ID(), offset, s.reliableOffset))
		return false
	}
	s.closeOffset = offset
	s.maybeCloseStream()
	return true
}

func (s *streamSequencer) maybeCloseStream() {
	if s.blocked || !s.isClosed() {
		return
	}
	if s.ignoreReadData {
		s.stream.onFinRead()
	} else {
		s.stream.OnDataAvailable()
	}
	s.bufferedFrames.clear()
}

func (s *streamSequencer) getReadableRegions(iov [][]byte) int {
	return s.bufferedFrames.getReadableRegions(iov)
}

// GetReadableRegion lends a contiguous span to the control and QPACK
// decoders until they advance the read cursor with MarkConsumed.
func (s *streamSequencer) GetReadableRegion() []byte {
	return s.bufferedFrames.getReadableRegion()
}

func (s *streamSequencer) peekRegion(offset uint64) []byte {
	return s.bufferedFrames.peekRegion(offset)
}

func (s *streamSequencer) readv(iov ...[]byte) int {
	bytesRead, readError, errorDetails := s.bufferedFrames.readv(iov...)
	if readError != qNoError {
		details := fmt.Sprintf("Stream %d: %s", s.stream.ID(), errorDetails)
		s.stream.onUnrecoverableError(readError, details)
		return bytesRead
	}
	s.stream.addBytesConsumed(uint64(bytesRead))
	return bytesRead
}

func (s *streamSequencer) hasBytesToRead() bool  { return s.bufferedFrames.hasBytesToRead() }
func (s *streamSequencer) readableBytes() uint64 { return s.bufferedFrames.readableBytes() }
func (s *streamSequencer) isClosed() bool        { return s.bufferedFrames.bytesConsumed() >= s.closeOffset }

func (s *streamSequencer) MarkConsumed(numBytesConsumed uint64) {
	if !s.bufferedFrames.markConsumed(numBytesConsumed) {
		s.stream.ResetWithError(resetErrorFromInternal(rErrorProcessingStream))
		return
	}
	s.stream.addBytesConsumed(numBytesConsumed)
}

func (s *streamSequencer) setBlockedUntilFlush() {
	s.blocked = true
}

func (s *streamSequencer) setUnblocked() {
	s.blocked = false
	if s.isClosed() || s.hasBytesToRead() {
		s.stream.OnDataAvailable()
	}
}

func (s *streamSequencer) stopReading() {
	if s.ignoreReadData {
		return
	}
	s.ignoreReadData = true
	s.flushBufferedFrames()
}

func (s *streamSequencer) releaseBuffer() { s.bufferedFrames.releaseWholeBuffer() }

func (s *streamSequencer) releaseBufferIfEmpty() {
	if s.bufferedFrames.empty() {
		s.bufferedFrames.releaseWholeBuffer()
	}
}

func (s *streamSequencer) flushBufferedFrames() {
	bytesFlushed := s.bufferedFrames.flushBufferedFrames()
	s.stream.addBytesConsumed(bytesFlushed)
	s.maybeCloseStream()
}

func (s *streamSequencer) numBytesBuffered() uint64 { return s.bufferedFrames.bytesBuffered() }
func (s *streamSequencer) numBytesConsumed() uint64 { return s.bufferedFrames.bytesConsumed() }

func (s *streamSequencer) isAllDataAvailable() bool {
	return s.numBytesConsumed()+s.numBytesBuffered() >= s.closeOffset
}

func (s *streamSequencer) debugString() string {
	return fmt.Sprintf("QuicStreamSequencer:  bytes buffered: %d\n  bytes consumed: %d\n  first missing byte: %d\n  next expected byte: %d\n  received frames: %s\n  has bytes to read: %t\n  frames received: %d\n  close offset bytes: %d\n  is closed: %t",
		s.numBytesBuffered(), s.numBytesConsumed(), s.bufferedFrames.firstMissingByte(), s.bufferedFrames.nextExpectedByte(), s.bufferedFrames.receivedFramesDebugString(), s.hasBytesToRead(), s.numFramesReceived, s.closeOffset, s.isClosed())
}
