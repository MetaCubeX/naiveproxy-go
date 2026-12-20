// Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/dec/decode.c in NaiveProxy v154.0.8037.49-5.

package brotli

const ringBufferWriteAheadSlack = 542

func (s *Decoder) unwrittenBytes(wrap bool) int {
	pos := s.pos
	if wrap && pos > s.ringBufferSize {
		pos = s.ringBufferSize
	}
	partialPosRB := s.rbRoundtrips*uint64(s.ringBufferSize) + uint64(pos)
	return int(partialPosRB - s.partialPosOut)
}

func (s *Decoder) writeRingBuffer(out *[]byte, force bool) Code {
	start := int(s.partialPosOut & uint64(s.ringBufferMask))
	toWrite := s.unwrittenBytes(true)
	numWritten := len(*out)
	if numWritten > toWrite {
		numWritten = toWrite
	}
	if s.metaBlockRemainingLen < 0 {
		return decoder_ERROR_FORMAT_BLOCK_LENGTH_1
	}
	copy((*out)[:numWritten], s.ringBuffer[start:start+numWritten])
	*out = (*out)[numWritten:]
	s.partialPosOut += uint64(numWritten)
	if numWritten < toWrite {
		if s.ringBufferSize == 1<<s.windowBits || force {
			return needOutput
		}
		return success
	}
	if s.ringBufferSize == 1<<s.windowBits && s.pos >= s.ringBufferSize {
		s.pos -= s.ringBufferSize
		s.rbRoundtrips++
		s.shouldWrapRingBuffer = s.pos != 0
	}
	return success
}

func (s *Decoder) wrapRingBuffer() {
	if s.shouldWrapRingBuffer {
		copy(s.ringBuffer[:s.pos], s.ringBuffer[s.ringBufferSize:])
		s.shouldWrapRingBuffer = false
	}
}

func (s *Decoder) ensureRingBuffer() {
	oldRingBuffer := s.ringBuffer
	if s.ringBufferSize == s.newRingBufferSize {
		return
	}
	// make zeroes the last two context bytes as well as the write-ahead slack.
	s.ringBuffer = make([]byte, s.newRingBufferSize+ringBufferWriteAheadSlack)
	if oldRingBuffer != nil {
		copy(s.ringBuffer, oldRingBuffer[:s.pos])
	}
	s.ringBufferSize = s.newRingBufferSize
	s.ringBufferMask = s.newRingBufferSize - 1
}

func (s *Decoder) skipMetadataBlock() Code {
	if s.metaBlockRemainingLen == 0 {
		return success
	}
	br := &s.br
	if br.getAvailableBits() >= 8 {
		var buf [8]byte
		nbytes := br.getAvailableBits() >> 3
		if nbytes > s.metaBlockRemainingLen {
			nbytes = s.metaBlockRemainingLen
		}
		br.copyBytes(buf[:nbytes])
		s.metaBlockRemainingLen -= nbytes
		if s.metaBlockRemainingLen == 0 {
			return success
		}
	}
	nbytes := br.remainingBytes()
	if nbytes > s.metaBlockRemainingLen {
		nbytes = s.metaBlockRemainingLen
	}
	if nbytes > 0 {
		br.dropBytes(nbytes)
		s.metaBlockRemainingLen -= nbytes
		if s.metaBlockRemainingLen == 0 {
			return success
		}
	}
	return needInput
}

func (s *Decoder) copyUncompressedBlockToOutput(out *[]byte) Code {
	s.ensureRingBuffer()
	for {
		switch s.substateUncompressed {
		case uncompressedNone:
			nbytes := s.br.remainingBytes()
			if nbytes > s.metaBlockRemainingLen {
				nbytes = s.metaBlockRemainingLen
			}
			if s.pos+nbytes > s.ringBufferSize {
				nbytes = s.ringBufferSize - s.pos
			}
			s.br.copyBytes(s.ringBuffer[s.pos : s.pos+nbytes])
			s.pos += nbytes
			s.metaBlockRemainingLen -= nbytes
			if s.pos < 1<<s.windowBits {
				if s.metaBlockRemainingLen == 0 {
					return success
				}
				return needInput
			}
			s.substateUncompressed = uncompressedWrite
			fallthrough
		case uncompressedWrite:

			if r := s.writeRingBuffer(out, false); r != success {
				return r
			}
			if s.ringBufferSize == 1<<s.windowBits {
				s.maxDistance = s.maxBackwardDistance
			}
			s.substateUncompressed = uncompressedNone
		}
	}
}

func (s *Decoder) calculateRingBufferSize() {
	windowSize := 1 << s.windowBits
	newRingBufferSize := windowSize
	minSize := s.ringBufferSize
	if minSize == 0 {
		minSize = 1024
	}
	if s.ringBufferSize == windowSize {
		return
	}
	if s.isMetadata {
		return
	}
	outputSize := 0
	if s.ringBuffer != nil {
		outputSize = s.pos
	}
	outputSize += s.metaBlockRemainingLen
	if minSize < outputSize {
		minSize = outputSize
	}
	// The client keeps the default canny_ringbuffer_allocation.
	for newRingBufferSize>>1 >= minSize {
		newRingBufferSize >>= 1
	}
	s.newRingBufferSize = newRingBufferSize
}
