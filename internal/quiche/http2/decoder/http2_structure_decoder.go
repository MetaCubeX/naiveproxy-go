// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/http2_structure_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

package decoder

type structure interface {
	encodedSize() int
	doDecode(*DecodeBuffer)
}

type structureDecoder struct {
	offset int
	buffer [FrameHeaderSize]byte
}

// The two header overloads of Start and Resume use the full DecodeBuffer.
// A payload structure must also fit within the frame's remaining payload.
func (s *structureDecoder) startHeader(out *FrameHeader, db *DecodeBuffer) bool {
	if db.Remaining() >= FrameHeaderSize {
		out.doDecode(db)
		return true
	}
	s.incompleteStart(db, FrameHeaderSize)
	return false
}

func (s *structureDecoder) resumeHeader(out *FrameHeader, db *DecodeBuffer) bool {
	if s.resumeFillingBuffer(db, FrameHeaderSize) {
		bufferDB := New(s.buffer[:FrameHeaderSize])
		out.doDecode(&bufferDB)
		return true
	}
	return false
}

func (s *structureDecoder) start(out structure, db *DecodeBuffer, remainingPayload *int) DecodeStatus {
	encodedSize := out.encodedSize()
	if db.MinLengthRemaining(*remainingPayload) >= encodedSize {
		out.doDecode(db)
		*remainingPayload -= encodedSize
		return DecodeDone
	}
	return s.incompleteStartInPayload(db, remainingPayload, encodedSize)
}

func (s *structureDecoder) resume(out structure, db *DecodeBuffer, remainingPayload *int) bool {
	encodedSize := out.encodedSize()
	if s.resumeFillingBufferInPayload(db, remainingPayload, encodedSize) {
		bufferDB := New(s.buffer[:encodedSize])
		out.doDecode(&bufferDB)
		return true
	}
	return false
}

func (s *structureDecoder) incompleteStart(db *DecodeBuffer, targetSize int) int {
	if targetSize > len(s.buffer) {
		return 0
	}
	numToCopy := db.MinLengthRemaining(targetSize)
	copy(s.buffer[:numToCopy], db.Cursor())
	s.offset = numToCopy
	db.AdvanceCursor(numToCopy)
	return numToCopy
}

func (s *structureDecoder) incompleteStartInPayload(db *DecodeBuffer, remainingPayload *int, targetSize int) DecodeStatus {
	if *remainingPayload < targetSize {
		targetSize = *remainingPayload
	}
	*remainingPayload -= s.incompleteStart(db, targetSize)
	if *remainingPayload > 0 && db.Empty() {
		return DecodeInProgress
	}
	return DecodeError
}

func (s *structureDecoder) resumeFillingBuffer(db *DecodeBuffer, targetSize int) bool {
	if targetSize < s.offset {
		return false
	}
	needed := targetSize - s.offset
	numToCopy := db.MinLengthRemaining(needed)
	copy(s.buffer[s.offset:s.offset+numToCopy], db.Cursor())
	db.AdvanceCursor(numToCopy)
	s.offset += numToCopy
	return needed == numToCopy
}

func (s *structureDecoder) resumeFillingBufferInPayload(db *DecodeBuffer, remainingPayload *int, targetSize int) bool {
	if targetSize < s.offset {
		return false
	}
	needed := targetSize - s.offset
	limit := needed
	if *remainingPayload < limit {
		limit = *remainingPayload
	}
	numToCopy := db.MinLengthRemaining(limit)
	copy(s.buffer[s.offset:s.offset+numToCopy], db.Cursor())
	db.AdvanceCursor(numToCopy)
	s.offset += numToCopy
	*remainingPayload -= numToCopy
	return needed == numToCopy
}
