// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/hpack_output_stream.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

type HpackOutputStream struct {
	buffer    []byte
	bitOffset uint
}

func (o *HpackOutputStream) AppendBits(bits uint8, bitSize uint) {
	newBitOffset := o.bitOffset + bitSize
	if o.bitOffset == 0 {
		o.buffer = append(o.buffer, bits<<(8-bitSize))
	} else if newBitOffset <= 8 {
		o.buffer[len(o.buffer)-1] |= bits << (8 - newBitOffset)
	} else {
		o.buffer[len(o.buffer)-1] |= bits >> (newBitOffset - 8)
		o.buffer = append(o.buffer, bits<<(16-newBitOffset))
	}
	o.bitOffset = newBitOffset % 8
}

func (o *HpackOutputStream) AppendPrefix(prefix HpackPrefix) {
	o.AppendBits(prefix.Bits, prefix.BitSize)
}

func (o *HpackOutputStream) AppendBytes(value string) { o.buffer = append(o.buffer, value...) }

func (o *HpackOutputStream) AppendUint32(i uint32) {
	n := 8 - o.bitOffset
	maxFirstByte := uint8(1<<n - 1)
	if i < uint32(maxFirstByte) {
		o.AppendBits(byte(i), n)
	} else {
		o.AppendBits(maxFirstByte, n)
		i -= uint32(maxFirstByte)
		for i&^0x7f != 0 {
			o.buffer = append(o.buffer, byte(i&0x7f)|0x80)
			i >>= 7
		}
		o.AppendBits(byte(i), 8)
	}
}

// MutableString returns the encoder buffer when byte aligned.
func (o *HpackOutputStream) MutableString() *[]byte { return &o.buffer }

func (o *HpackOutputStream) TakeString() []byte {
	out := o.buffer
	o.buffer = nil
	o.bitOffset = 0
	return out
}

func (o *HpackOutputStream) BoundedTakeString(maxSize int) []byte {
	if len(o.buffer) > maxSize {
		overflow := append([]byte(nil), o.buffer[maxSize:]...)
		out := o.buffer[:maxSize:maxSize]
		o.buffer = overflow
		return out
	}
	return o.TakeString()
}

func (o *HpackOutputStream) Size() int { return len(o.buffer) }
