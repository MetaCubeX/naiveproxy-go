// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/core/spdy_frame_builder.{h,cc} in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"encoding/binary"

	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

// The client uses SpdyFrameBuilder's owned buffer. offset is the start of
// the current frame, and length counts only the bytes written in this frame.
type FrameBuilder struct {
	buffer []byte
	length int
	offset int
}

func NewFrameBuilder(size int) FrameBuilder {
	return FrameBuilder{buffer: make([]byte, size)}
}

func (b *FrameBuilder) totalLength() int { return b.offset + b.length }

func (b *FrameBuilder) getWritableBuffer(length int) []byte {
	if !b.canWrite(length) {
		return nil
	}
	start := b.offset + b.length
	return b.buffer[start : start+length]
}

func (b *FrameBuilder) seek(length int) bool {
	if !b.canWrite(length) {
		return false
	}
	b.length += length
	return true
}

func (b *FrameBuilder) beginNewFrame(frameType decoder.FrameType, flags byte, streamID uint32) bool {
	rawFrameType := serializeFrameType(frameType)
	if b.length > 0 {
		b.offset += b.length
		b.length = 0
	}
	success := b.writeUInt24(uint32(len(b.buffer) - b.offset - decoder.FrameHeaderSize))
	success = b.WriteUInt8(rawFrameType) && success
	success = b.WriteUInt8(flags) && success
	success = b.WriteUInt32(streamID) && success
	return success
}

func (b *FrameBuilder) BeginNewFrameWithLength(frameType decoder.FrameType, flags byte, streamID uint32, length int) bool {
	rawFrameType := serializeFrameType(frameType)
	return b.beginNewFrameInternal(rawFrameType, flags, streamID, length)
}

func (b *FrameBuilder) beginNewUncheckedFrame(rawFrameType, flags byte, streamID uint32, length int) bool {
	return b.beginNewFrameInternal(rawFrameType, flags, streamID, length)
}

func (b *FrameBuilder) beginNewFrameInternal(rawFrameType, flags byte, streamID uint32, length int) bool {
	b.offset += b.length
	b.length = 0
	success := b.writeUInt24(uint32(length))
	success = b.WriteUInt8(rawFrameType) && success
	success = b.WriteUInt8(flags) && success
	success = b.WriteUInt32(streamID) && success
	return success
}

func (b *FrameBuilder) Take() []byte {
	frame := b.buffer[:b.totalLength()]
	b.buffer = nil
	b.length = 0
	b.offset = 0
	return frame
}

func (b *FrameBuilder) WriteUInt8(value byte) bool {
	return b.WriteBytes([]byte{value})
}

func (b *FrameBuilder) writeUInt16(value uint16) bool {
	var data [2]byte
	binary.BigEndian.PutUint16(data[:], value)
	return b.WriteBytes(data[:])
}

func (b *FrameBuilder) writeUInt24(value uint32) bool {
	var data [4]byte
	binary.BigEndian.PutUint32(data[:], value)
	return b.WriteBytes(data[1:])
}

func (b *FrameBuilder) WriteUInt32(value uint32) bool {
	var data [4]byte
	binary.BigEndian.PutUint32(data[:], value)
	return b.WriteBytes(data[:])
}

func (b *FrameBuilder) writeUInt64(value uint64) bool {
	var upper, lower [4]byte
	binary.BigEndian.PutUint32(upper[:], uint32(value>>32))
	binary.BigEndian.PutUint32(lower[:], uint32(value))
	return b.WriteBytes(upper[:]) && b.WriteBytes(lower[:])
}

func (b *FrameBuilder) WriteBytes(data []byte) bool {
	dataLen := len(data)
	if !b.canWrite(dataLen) {
		return false
	}
	dest := b.getWritableBuffer(dataLen)
	copy(dest, data)
	b.seek(dataLen)
	return true
}

func (b *FrameBuilder) canWrite(length int) bool {
	// Go lengths are signed. Negative values correspond to lengths beyond
	// the C++ unsigned mask and must not be passed to a slice expression.
	if length < 0 || length > lengthMask {
		return false
	}
	if length > len(b.buffer)-b.offset-b.length {
		return false
	}
	return true
}
