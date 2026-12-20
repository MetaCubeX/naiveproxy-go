// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/decode_buffer.{h,cc} in NaiveProxy v154.0.8037.49-5.

package decoder

// DecodeBuffer is a non-owning cursor. Like DecodeBuffer in QUICHE its
// fixed-width accessors are used after the corresponding length checks.
type DecodeBuffer struct {
	data   []byte
	offset int
}

func New(data []byte) DecodeBuffer      { return DecodeBuffer{data: data} }
func (db *DecodeBuffer) Empty() bool    { return db.offset >= len(db.data) }
func (db *DecodeBuffer) HasData() bool  { return db.offset < len(db.data) }
func (db *DecodeBuffer) Remaining() int { return len(db.data) - db.offset }
func (db *DecodeBuffer) Offset() int    { return db.offset }
func (db *DecodeBuffer) FullSize() int  { return len(db.data) }

func (db *DecodeBuffer) MinLengthRemaining(length int) int {
	if n := db.Remaining(); n < length {
		return n
	}
	return length
}

func (db *DecodeBuffer) Cursor() []byte      { return db.data[db.offset:] }
func (db *DecodeBuffer) AdvanceCursor(n int) { db.offset += n }

func (db *DecodeBuffer) DecodeChar() byte {
	b := db.data[db.offset]
	db.offset++
	return b
}

func (db *DecodeBuffer) DecodeUInt8() uint8 {
	return uint8(db.DecodeChar())
}

func (db *DecodeBuffer) DecodeUInt16() uint16 {
	b1 := db.DecodeUInt8()
	b2 := db.DecodeUInt8()
	return uint16(b1)<<8 | uint16(b2)
}

func (db *DecodeBuffer) DecodeUInt24() uint32 {
	b1 := db.DecodeUInt8()
	b2 := db.DecodeUInt8()
	b3 := db.DecodeUInt8()
	return uint32(b1)<<16 | uint32(b2)<<8 | uint32(b3)
}

func (db *DecodeBuffer) DecodeUInt31() uint32 {
	b1 := db.DecodeUInt8() & 0x7f
	b2 := db.DecodeUInt8()
	b3 := db.DecodeUInt8()
	b4 := db.DecodeUInt8()
	return uint32(b1)<<24 | uint32(b2)<<16 | uint32(b3)<<8 | uint32(b4)
}

func (db *DecodeBuffer) DecodeUInt32() uint32 {
	b1 := db.DecodeUInt8()
	b2 := db.DecodeUInt8()
	b3 := db.DecodeUInt8()
	b4 := db.DecodeUInt8()
	return uint32(b1)<<24 | uint32(b2)<<16 | uint32(b3)<<8 | uint32(b4)
}

type DecodeBufferSubset struct {
	DecodeBuffer
	baseBuffer *DecodeBuffer
}

func (db *DecodeBuffer) Subset(subsetLen int) DecodeBufferSubset {
	subsetLen = db.MinLengthRemaining(subsetLen)
	// Limit capacity as well as length so a borrowed view stops at this frame.
	return DecodeBufferSubset{New(db.Cursor()[:subsetLen:subsetLen]), db}
}

// Commit performs DecodeBufferSubset's destructor at the end of the
// decoding scope. A subset only consumes bytes actually read from it.
func (db *DecodeBufferSubset) Commit() {
	offset := db.Offset()
	db.baseBuffer.AdvanceCursor(offset)
	db.baseBuffer = nil
}
