// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/decoder/hpack_decoder_string_buffer.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

type stringBufferState uint8

const (
	stringReset stringBufferState = iota
	stringCollecting
	stringComplete
)

type stringBufferBacking uint8

const (
	backingReset stringBufferBacking = iota
	backingUnbuffered
	backingBuffered
)

type HpackDecoderStringBuffer struct {
	buffer, value    []byte
	decoder          HpackHuffmanDecoder
	remainingLen     uint64
	isHuffmanEncoded bool
	state            stringBufferState
	backing          stringBufferBacking
}

func (b *HpackDecoderStringBuffer) Reset() {
	b.state = stringReset
	b.value = nil // Drop the Go reference to any borrowed fragment.
}

func (b *HpackDecoderStringBuffer) OnStart(huffmanEncoded bool, length uint64) {
	b.remainingLen = length
	b.isHuffmanEncoded = huffmanEncoded
	b.state = stringCollecting
	if huffmanEncoded {
		b.decoder.Reset()
		b.buffer = b.buffer[:0]
		b.backing = backingBuffered
		length = length * 8 / 5
		if uint64(cap(b.buffer)) < length {
			b.buffer = make([]byte, 0, length)
		}
	} else {
		b.backing = backingReset
		b.value = nil
	}
}

func (b *HpackDecoderStringBuffer) OnData(data []byte) bool {
	b.remainingLen -= uint64(len(data))
	if b.isHuffmanEncoded {
		return b.decoder.Decode(data, &b.buffer)
	}
	if b.backing == backingReset {
		if b.remainingLen == 0 {
			b.value = data
			b.backing = backingUnbuffered
			return true
		}
		b.backing = backingBuffered
		length := b.remainingLen + uint64(len(data))
		if uint64(cap(b.buffer)) < length {
			b.buffer = make([]byte, 0, length)
		}
		b.buffer = append(b.buffer[:0], data...)
		return true
	}
	b.buffer = append(b.buffer, data...)
	return true
}

func (b *HpackDecoderStringBuffer) OnEnd() bool {
	if b.isHuffmanEncoded {
		if !b.decoder.InputProperlyTerminated() {
			return false
		}
		b.value = b.buffer
	} else if b.backing == backingBuffered {
		b.value = b.buffer
	}
	b.state = stringComplete
	return true
}

func (b *HpackDecoderStringBuffer) BufferStringIfUnbuffered() {
	if b.state != stringReset && b.backing == backingUnbuffered {
		b.buffer = append(b.buffer[:0], b.value...)
		if b.state == stringComplete {
			b.value = b.buffer
		}
		b.backing = backingBuffered
	}
}

func (b *HpackDecoderStringBuffer) IsBuffered() bool {
	return b.state != stringReset && b.backing == backingBuffered
}

// str returns a borrowed view of the complete string. The caller must
// copy it before Reset or the next input fragment can reuse its storage.
func (b *HpackDecoderStringBuffer) str() []byte {
	return b.value[:len(b.value):len(b.value)]
}

func (b *HpackDecoderStringBuffer) ReleaseString() string {
	if b.state == stringComplete {
		b.state = stringReset
		if b.backing == backingBuffered {
			// Go copies the bytes when taking ownership as an immutable string.
			value := string(b.buffer)
			b.buffer, b.value = nil, nil
			return value
		}
		value := string(b.value)
		b.value = nil
		return value
	}
	return ""
}
