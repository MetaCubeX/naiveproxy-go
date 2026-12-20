// Copyright (c) 2020 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/common/quiche_data_reader.{h,cc} in NaiveProxy v154.0.8037.49-5.

package common

import "encoding/binary"

// DataReader is QuicheDataReader in NETWORK_BYTE_ORDER. Fixed-length reads
// exhaust the input on failure. An incomplete VarInt62 leaves the cursor alone.
type DataReader struct {
	data []byte
	pos  int
}

func NewDataReader(data []byte) DataReader { return DataReader{data: data} }

func (r *DataReader) ReadUInt8(result *uint8) bool {
	var data [1]byte
	if !r.ReadBytes(data[:]) {
		return false
	}
	*result = data[0]
	return true
}

func (r *DataReader) ReadUInt16(result *uint16) bool {
	var data [2]byte
	if !r.ReadBytes(data[:]) {
		return false
	}
	*result = binary.BigEndian.Uint16(data[:])
	return true
}

func (r *DataReader) ReadUInt24(result *uint32) bool {
	*result = 0
	var data [4]byte
	if !r.ReadBytes(data[1:]) {
		return false
	}
	*result = binary.BigEndian.Uint32(data[:])
	return true
}

func (r *DataReader) ReadUInt32(result *uint32) bool {
	var data [4]byte
	if !r.ReadBytes(data[:]) {
		return false
	}
	*result = binary.BigEndian.Uint32(data[:])
	return true
}

func (r *DataReader) ReadUInt64(result *uint64) bool {
	var data [8]byte
	if !r.ReadBytes(data[:]) {
		return false
	}
	*result = binary.BigEndian.Uint64(data[:])
	return true
}

func (r *DataReader) ReadBytesToUInt64(numBytes int, result *uint64) bool {
	*result = 0
	var data [8]byte
	if numBytes < 0 || numBytes > len(data) {
		return false
	}
	if !r.ReadBytes(data[len(data)-numBytes:]) {
		return false
	}
	*result = binary.BigEndian.Uint64(data[:])
	return true
}

func (r *DataReader) ReadStringPiece16(result *[]byte) bool {
	var resultLen uint16
	if !r.ReadUInt16(&resultLen) {
		return false
	}
	return r.ReadStringPiece(result, uint64(resultLen))
}

func (r *DataReader) ReadStringPiece8(result *[]byte) bool {
	var resultLen uint8
	if !r.ReadUInt8(&resultLen) {
		return false
	}
	return r.ReadStringPiece(result, uint64(resultLen))
}

func (r *DataReader) ReadStringPiece(result *[]byte, size uint64) bool {
	if !r.CanRead(size) {
		r.onFailure()
		return false
	}
	end := r.pos + int(size)
	*result = r.data[r.pos:end:end]
	r.pos = end
	return true
}

func (r *DataReader) ReadAtMost(size int) []byte {
	actualSize := size
	if actualSize < 0 {
		actualSize = 0
	}
	if actualSize > r.BytesRemaining() {
		actualSize = r.BytesRemaining()
	}
	result := r.data[r.pos : r.pos+actualSize : r.pos+actualSize]
	r.AdvancePos(actualSize)
	return result
}

func (r *DataReader) ReadTag(tag *uint32) bool {
	var data [4]byte
	if !r.ReadBytes(data[:]) {
		return false
	}
	// QUIC tags use the native byte layout of the little-endian reference.
	*tag = binary.LittleEndian.Uint32(data[:])
	return true
}

func (r *DataReader) PeekVarInt62Length() int {
	next := r.data[r.pos:]
	if r.BytesRemaining() == 0 {
		return 0
	}
	return 1 << ((next[0] & 0b11000000) >> 6)
}

func (r *DataReader) ReadVarInt62(result *uint64) bool {
	remaining := r.BytesRemaining()
	next := r.data[r.pos:]
	if remaining != 0 {
		switch next[0] & 0xc0 {
		case 0xc0:
			if remaining >= 8 {
				*result = uint64(next[0]&0x3f)<<56 +
					uint64(next[1])<<48 +
					uint64(next[2])<<40 +
					uint64(next[3])<<32 +
					uint64(next[4])<<24 +
					uint64(next[5])<<16 +
					uint64(next[6])<<8 +
					uint64(next[7])
				r.AdvancePos(8)
				return true
			}
			return false
		case 0x80:
			if remaining >= 4 {
				*result = uint64(next[0]&0x3f)<<24 +
					uint64(next[1])<<16 +
					uint64(next[2])<<8 +
					uint64(next[3])
				r.AdvancePos(4)
				return true
			}
			return false
		case 0x40:
			if remaining >= 2 {
				*result = uint64(next[0]&0x3f)<<8 + uint64(next[1])
				r.AdvancePos(2)
				return true
			}
			return false
		case 0x00:
			*result = uint64(next[0] & 0x3f)
			r.AdvancePos(1)
			return true
		}
	}
	return false
}

func (r *DataReader) ReadStringPieceVarInt62(result *[]byte) bool {
	var resultLength uint64
	if !r.ReadVarInt62(&resultLength) {
		return false
	}
	return r.ReadStringPiece(result, resultLength)
}

func (r *DataReader) ReadRemainingPayload() []byte {
	payload := r.PeekRemainingPayload()
	r.pos = len(r.data)
	return payload
}

func (r *DataReader) PeekRemainingPayload() []byte  { return r.data[r.pos:len(r.data):len(r.data)] }
func (r *DataReader) FullPayload() []byte           { return r.data[:len(r.data):len(r.data)] }
func (r *DataReader) PreviouslyReadPayload() []byte { return r.data[:r.pos:r.pos] }

func (r *DataReader) ReadBytes(result []byte) bool {
	size := len(result)
	if !r.CanRead(uint64(size)) {
		r.onFailure()
		return false
	}
	copy(result, r.data[r.pos:r.pos+size])
	r.pos += size
	return true
}

func (r *DataReader) Seek(size int) bool {
	if !r.CanRead(uint64(size)) {
		r.onFailure()
		return false
	}
	r.pos += size
	return true
}

func (r *DataReader) IsDoneReading() bool { return len(r.data) == r.pos }

func (r *DataReader) BytesRemaining() int {
	if r.pos > len(r.data) {
		return 0
	}
	return len(r.data) - r.pos
}

func (r *DataReader) TruncateRemaining(truncationLength int) bool {
	if truncationLength < 0 || truncationLength > r.BytesRemaining() {
		return false
	}
	r.data = r.data[:r.pos+truncationLength]
	return true
}

func (r *DataReader) CanRead(bytes uint64) bool {
	if uint(r.pos) > uint(len(r.data)) {
		return false
	}
	return bytes <= uint64(len(r.data)-r.pos)
}

func (r *DataReader) onFailure() { r.pos = len(r.data) }

func (r *DataReader) PeekByte() byte {
	if r.pos >= len(r.data) {
		return 0
	}
	return r.data[r.pos]
}

func (r *DataReader) Pos() int              { return r.pos }
func (r *DataReader) AdvancePos(amount int) { r.pos += amount }
