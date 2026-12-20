// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_stream_sequencer.cc in NaiveProxy v154.0.8037.49-5.

package core

import "fmt"

// Stream and the CRYPTO reader dispatch notifications under the session
// lock. Return consumed byte counts to the caller for AddBytesConsumed.
type streamSequencer struct {
	streamID                   uint32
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

func newStreamSequencer() streamSequencer {
	return streamSequencer{
		bufferedFrames: newStreamSequencerBuffer(streamReceiveWindowLimit),
		closeOffset:    ^uint64(0),
	}
}

func (s *streamSequencer) onStreamFrame(f quicFrame) (flushed uint64, dataAvailable bool, err error) {
	s.streamID = f.id
	s.numFramesReceived++
	dataLen := uint64(len(f.data))
	if f.fin {
		dataAvailable, err = s.closeStreamAtOffset(f.offset + dataLen)
		if err != nil || dataLen == 0 {
			return 0, dataAvailable, err
		}
	}
	if dataLen == 0 {
		return 0, false, nil
	}
	flushed, notify, err := s.onFrameData(f.offset, f.data, f.typ)
	return flushed, dataAvailable || notify, err
}

func (s *streamSequencer) onCryptoFrame(f quicFrame) (dataAvailable bool, err error) {
	s.streamID = maxQuicStreamID
	s.numFramesReceived++
	if len(f.data) == 0 {
		return false, nil
	}
	_, dataAvailable, err = s.onFrameData(f.offset, f.data, fCrypto)
	return dataAvailable, err
}

func (s *streamSequencer) onReliableReset(reliableSize uint64) {
	s.reliableOffset = reliableSize
}

func (s *streamSequencer) onFrameData(byteOffset uint64, dataBuffer []byte, frameType uint64) (flushed uint64, dataAvailable bool, err error) {
	s.highestOffset = maxBytes(s.highestOffset, byteOffset+uint64(len(dataBuffer)))
	previousReadableBytes := s.bufferedFrames.readableBytes()
	bytesWritten, streamErr := s.bufferedFrames.onStreamData(byteOffset, dataBuffer)
	if streamErr != nil {
		streamErr.FrameType = frameType
		streamErr.Reason = fmt.Sprintf("Stream %d: %s: %s", s.streamID, quicErrorCodeToString(streamErr.internal), streamErr.Reason)
		return 0, false, streamErr
	}
	if bytesWritten == 0 {
		s.numDuplicateFramesReceived++
		return 0, false, nil
	}
	if s.blocked {
		return 0, false, nil
	}
	if s.levelTriggered {
		if s.bufferedFrames.readableBytes() > previousReadableBytes {
			if s.ignoreReadData {
				return s.flushBufferedFrames(), false, nil
			}
			return 0, true, nil
		}
		return 0, false, nil
	}
	streamUnblocked := previousReadableBytes == 0 && s.bufferedFrames.readableBytes() > 0
	if streamUnblocked {
		if s.ignoreReadData {
			return s.flushBufferedFrames(), false, nil
		}
		return 0, true, nil
	}
	return 0, false, nil
}

func (s *streamSequencer) closeStreamAtOffset(offset uint64) (dataAvailable bool, err error) {
	if s.closeOffset != ^uint64(0) && offset != s.closeOffset {
		return false, newConnectionCloseFrame(qStreamSequencerInvalidState, 0, fmt.Sprintf("Stream %d received new final offset: %d, which is different from close offset: %d", s.streamID, offset, s.closeOffset), fStream)
	}
	if offset < s.highestOffset {
		return false, newConnectionCloseFrame(qStreamSequencerInvalidState, 0, fmt.Sprintf("Stream %d received fin with offset: %d, which reduces current highest offset: %d", s.streamID, offset, s.highestOffset), fStream)
	}
	if offset < s.reliableOffset {
		return false, newConnectionCloseFrame(qStreamMultipleOffset, 0, fmt.Sprintf("Stream %d received fin with offset: %d, which reduces current reliable offset: %d", s.streamID, offset, s.reliableOffset), fStream)
	}
	s.closeOffset = offset
	return s.maybeCloseStream(), nil
}

func (s *streamSequencer) maybeCloseStream() (dataAvailable bool) {
	if s.blocked || !s.isClosed() {
		return false
	}
	dataAvailable = !s.ignoreReadData
	s.bufferedFrames.clear()
	return dataAvailable
}

func (s *streamSequencer) getReadableRegions(iov [][]byte) int {
	return s.bufferedFrames.getReadableRegions(iov)
}

func (s *streamSequencer) getReadableRegion() []byte {
	return s.bufferedFrames.getReadableRegion()
}

func (s *streamSequencer) peekRegion(offset uint64) []byte {
	return s.bufferedFrames.peekRegion(offset)
}

func (s *streamSequencer) readv(iov ...[]byte) (int, *ConnectionError) {
	bytesRead, err := s.bufferedFrames.readv(iov...)
	if err != nil {
		err.Reason = fmt.Sprintf("Stream %d: %s", s.streamID, err.Reason)
	}
	return bytesRead, err
}

func (s *streamSequencer) hasBytesToRead() bool  { return s.bufferedFrames.hasBytesToRead() }
func (s *streamSequencer) readableBytes() uint64 { return s.bufferedFrames.readableBytes() }
func (s *streamSequencer) isClosed() bool        { return s.bufferedFrames.bytesConsumed() >= s.closeOffset }

func (s *streamSequencer) markConsumed(numBytesConsumed uint64) bool {
	return s.bufferedFrames.markConsumed(numBytesConsumed)
}

func (s *streamSequencer) setBlockedUntilFlush() {
	s.blocked = true
}

func (s *streamSequencer) setUnblocked() bool {
	s.blocked = false
	return s.isClosed() || s.hasBytesToRead()
}

func (s *streamSequencer) stopReading() uint64 {
	if s.ignoreReadData {
		return 0
	}
	s.ignoreReadData = true
	return s.flushBufferedFrames()
}

func (s *streamSequencer) releaseBuffer() { s.bufferedFrames.releaseWholeBuffer() }

func (s *streamSequencer) releaseBufferIfEmpty() {
	if s.bufferedFrames.empty() {
		s.bufferedFrames.releaseWholeBuffer()
	}
}

func (s *streamSequencer) flushBufferedFrames() uint64 {
	bytesFlushed := s.bufferedFrames.flushBufferedFrames()
	s.maybeCloseStream()
	return bytesFlushed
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
