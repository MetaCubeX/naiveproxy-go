// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/huffman/hpack_huffman_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

const (
	huffmanCodeBitCount        = 32
	huffmanAccumulatorBitCount = 64
	extraAccumulatorBitCount   = huffmanAccumulatorBitCount - huffmanCodeBitCount
)

type prefixInfo struct {
	firstCode      uint32
	codeLength     uint16
	firstCanonical uint16
}

func (p prefixInfo) decodeToCanonical(bits uint32) uint32 {
	ordinalInLength := (bits - p.firstCode) >> (huffmanCodeBitCount - p.codeLength)
	return uint32(p.firstCanonical) + ordinalInLength
}

type HuffmanBitBuffer struct {
	accumulator uint64
	count       uint
}

func (b *HuffmanBitBuffer) Reset() {
	b.accumulator = 0
	b.count = 0
}

func (b *HuffmanBitBuffer) AppendBytes(input []byte) int {
	freeCount := b.freeCount()
	bytesAvailable := len(input)
	if freeCount < 8 || bytesAvailable == 0 {
		return 0
	}
	bytesUsed := 0
	for {
		octet := uint64(input[bytesUsed])
		freeCount -= 8
		b.accumulator |= octet << freeCount
		bytesUsed++
		if freeCount < 8 || bytesUsed == bytesAvailable {
			break
		}
	}
	b.count += uint(bytesUsed * 8)
	return bytesUsed
}

func (b *HuffmanBitBuffer) freeCount() uint {
	return huffmanAccumulatorBitCount - b.count
}

func (b *HuffmanBitBuffer) ConsumeBits(length uint) {
	b.accumulator <<= length
	b.count -= length
}

func (b *HuffmanBitBuffer) InputProperlyTerminated() bool {
	if b.count < 8 {
		if b.count == 0 {
			return true
		}
		expected := ^(^uint64(0) >> b.count)
		return b.accumulator == expected
	}
	return false
}

type HpackHuffmanDecoder struct{ bitBuffer HuffmanBitBuffer }

func (d *HpackHuffmanDecoder) Reset() { d.bitBuffer.Reset() }

func (d *HpackHuffmanDecoder) InputProperlyTerminated() bool {
	return d.bitBuffer.InputProperlyTerminated()
}

// hpack_huffman_decoder_optimizations defaults to false, selecting DecodeOld.
func (d *HpackHuffmanDecoder) Decode(input []byte, output *[]byte) bool {
	b := &d.bitBuffer
	input = input[b.AppendBytes(input):]
	for {
		if b.count >= 7 {
			shortCode := uint8(b.accumulator >> (huffmanAccumulatorBitCount - 7))
			if int(shortCode) < len(shortCodeTableOld) {
				info := shortCodeTableOld[shortCode]
				b.ConsumeBits(uint(info.length))
				*output = append(*output, info.symbol)
				continue
			}
		} else {
			bytesUsed := b.AppendBytes(input)
			if bytesUsed > 0 {
				input = input[bytesUsed:]
				continue
			}
		}
		codePrefix := uint32(b.accumulator >> extraAccumulatorBitCount)
		prefixInfo := prefixToInfo(codePrefix)
		if uint(prefixInfo.codeLength) <= b.count {
			canonical := prefixInfo.decodeToCanonical(codePrefix)
			if canonical < 256 {
				*output = append(*output, canonicalToSymbol[canonical])
				b.ConsumeBits(uint(prefixInfo.codeLength))
				continue
			}
			return false // explicit EOS
		}
		bytesUsed := b.AppendBytes(input)
		if bytesUsed == 0 {
			return true
		}
		input = input[bytesUsed:]
	}
}
