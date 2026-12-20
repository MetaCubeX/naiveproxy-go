// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/common/quiche_data_writer.{h,cc} in NaiveProxy v154.0.8037.49-5.

package common

import "encoding/binary"

const (
	VarInt62MaxValue   = 0x3fffffffffffffff
	varInt62ErrorMask  = 0xc000000000000000
	varInt62Mask8Bytes = 0x3fffffffc0000000
	varInt62Mask4Bytes = 0x000000003fffc000
	varInt62Mask2Bytes = 0x0000000000003fc0
)

// DataWriter is QuicheDataWriter in NETWORK_BYTE_ORDER. The initial length
// of buffer is the writer's capacity. A failed write never grows it.
type DataWriter struct {
	buffer []byte
	length int
}

func NewDataWriter(buffer []byte) DataWriter { return DataWriter{buffer: buffer} }

func (w *DataWriter) Length() int  { return w.length }
func (w *DataWriter) Data() []byte { return w.buffer[:w.length] }

func (w *DataWriter) WriteUInt8(value uint8) bool {
	return w.WriteBytes([]byte{value})
}

func (w *DataWriter) WriteUInt16(value uint16) bool {
	var data [2]byte
	binary.BigEndian.PutUint16(data[:], value)
	return w.WriteBytes(data[:])
}

func (w *DataWriter) WriteUInt32(value uint32) bool {
	var data [4]byte
	binary.BigEndian.PutUint32(data[:], value)
	return w.WriteBytes(data[:])
}

func (w *DataWriter) WriteUInt64(value uint64) bool {
	var data [8]byte
	binary.BigEndian.PutUint64(data[:], value)
	return w.WriteBytes(data[:])
}

func (w *DataWriter) WriteBytesToUInt64(numBytes int, value uint64) bool {
	var data [8]byte
	if numBytes < 0 || numBytes > len(data) {
		return false
	}
	binary.BigEndian.PutUint64(data[:], value)
	return w.WriteBytes(data[len(data)-numBytes:])
}

func (w *DataWriter) WriteStringPiece16(val []byte) bool {
	if len(val) > 0xffff {
		return false
	}
	if !w.WriteUInt16(uint16(len(val))) {
		return false
	}
	return w.WriteBytes(val)
}

func (w *DataWriter) BeginWrite(length int) []byte {
	if w.length > len(w.buffer) {
		return nil
	}
	if length < 0 || len(w.buffer)-w.length < length {
		return nil
	}
	return w.buffer[w.length : w.length+length]
}

func (w *DataWriter) WriteBytes(data []byte) bool {
	dest := w.BeginWrite(len(data))
	if dest == nil {
		return false
	}
	copy(dest, data)
	w.length += len(data)
	return true
}

func (w *DataWriter) WriteRepeatedByte(value byte, count int) bool {
	dest := w.BeginWrite(count)
	if dest == nil {
		return false
	}
	for i := range dest {
		dest[i] = value
	}
	w.length += count
	return true
}

func (w *DataWriter) WritePadding() {
	if w.length > len(w.buffer) {
		return
	}
	for i := w.length; i < len(w.buffer); i++ {
		w.buffer[i] = 0
	}
	w.length = len(w.buffer)
}

func (w *DataWriter) WritePaddingBytes(count int) bool { return w.WriteRepeatedByte(0, count) }

func (w *DataWriter) WriteTag(tag uint32) bool {
	var data [4]byte
	binary.LittleEndian.PutUint32(data[:], tag)
	return w.WriteBytes(data[:])
}

func (w *DataWriter) WriteVarInt62(value uint64) bool {
	remainingBytes := w.Remaining()
	next := w.buffer[w.length:]
	if value&varInt62ErrorMask == 0 {
		if value&varInt62Mask8Bytes != 0 {
			if remainingBytes >= 8 {
				next[0] = byte((value>>56)&0x3f) + 0xc0
				next[1] = byte(value >> 48)
				next[2] = byte(value >> 40)
				next[3] = byte(value >> 32)
				next[4] = byte(value >> 24)
				next[5] = byte(value >> 16)
				next[6] = byte(value >> 8)
				next[7] = byte(value)
				w.IncreaseLength(8)
				return true
			}
			return false
		}
		if value&varInt62Mask4Bytes != 0 {
			if remainingBytes >= 4 {
				next[0] = byte((value>>24)&0x3f) + 0x80
				next[1] = byte(value >> 16)
				next[2] = byte(value >> 8)
				next[3] = byte(value)
				w.IncreaseLength(4)
				return true
			}
			return false
		}
		if value&varInt62Mask2Bytes != 0 {
			if remainingBytes >= 2 {
				next[0] = byte((value>>8)&0x3f) + 0x40
				next[1] = byte(value)
				w.IncreaseLength(2)
				return true
			}
			return false
		}
		if remainingBytes >= 1 {
			next[0] = byte(value & 0x3f)
			w.IncreaseLength(1)
			return true
		}
		return false
	}
	return false
}

func (w *DataWriter) WriteStringPieceVarInt62(stringPiece []byte) bool {
	if !w.WriteVarInt62(uint64(len(stringPiece))) {
		return false
	}
	if len(stringPiece) != 0 {
		if !w.WriteBytes(stringPiece) {
			return false
		}
	}
	return true
}

func GetVarInt62Len(value uint64) int {
	if value&varInt62ErrorMask != 0 {
		return 0
	}
	if value&varInt62Mask8Bytes != 0 {
		return 8
	}
	if value&varInt62Mask4Bytes != 0 {
		return 4
	}
	if value&varInt62Mask2Bytes != 0 {
		return 2
	}
	return 1
}

func (w *DataWriter) WriteVarInt62WithForcedLength(value uint64, writeLength int) bool {
	remainingBytes := w.Remaining()
	if remainingBytes < writeLength {
		return false
	}
	minLength := GetVarInt62Len(value)
	if writeLength < minLength {
		return false
	}
	if writeLength == minLength {
		return w.WriteVarInt62(value)
	}
	if writeLength == 2 {
		return w.WriteUInt8(0b01000000) && w.WriteUInt8(uint8(value))
	}
	if writeLength == 4 {
		return w.WriteUInt8(0b10000000) && w.WriteUInt8(0) && w.WriteUInt16(uint16(value))
	}
	if writeLength == 8 {
		return w.WriteUInt8(0b11000000) && w.WriteUInt8(0) && w.WriteUInt16(0) && w.WriteUInt32(uint32(value))
	}
	return false
}

func (w *DataWriter) Seek(length int) bool {
	if w.BeginWrite(length) == nil {
		return false
	}
	w.length += length
	return true
}

func (w *DataWriter) Capacity() int            { return len(w.buffer) }
func (w *DataWriter) Remaining() int           { return len(w.buffer) - w.length }
func (w *DataWriter) Buffer() []byte           { return w.buffer }
func (w *DataWriter) IncreaseLength(delta int) { w.length += delta }
