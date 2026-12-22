// Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/dec/bit_reader.{c,h} in NaiveProxy v154.0.8037.49-5.

package brotli

import "encoding/binary"

const (
	shortFillBitWindowRead = 4 // sizeof(brotli_reg_t) >> 1 on the 64-bit path
	fastInputSlack         = 28
)

type bitReader struct {
	val     uint64
	bitPos  int
	in      []byte
	nextIn  int
	guardIn int
}

type bitReaderState struct {
	val    uint64
	bitPos int
	in     []byte
	nextIn int
}

func bitMask(n int) uint64 {
	return ^(^uint64(0) << n)
}

func (br *bitReader) init() {
	br.val = 0
	br.bitPos = 0
}

// The upstream 64-bit unaligned path has an alignment mask of zero.
func (br *bitReader) warmup() bool {
	if br.getAvailableBits() == 0 {
		br.val = 0
		if !br.pullByte() {
			return false
		}
	}
	return true
}

func (br *bitReader) getAvailIn() int {
	return len(br.in) - br.nextIn
}

func (br *bitReader) saveState() bitReaderState {
	// Keep the input base. Unload can return prefetched bytes from before
	// the saved next_in when a read transaction is rolled back.
	return bitReaderState{
		val:    br.val,
		bitPos: br.bitPos,
		in:     br.in,
		nextIn: br.nextIn,
	}
}

func (br *bitReader) setInput(input []byte, nextIn int) {
	br.in = input
	br.nextIn = nextIn
	availIn := len(input) - nextIn
	if availIn > fastInputSlack-1 {
		br.guardIn = nextIn + (availIn - (fastInputSlack - 1))
	} else {
		br.guardIn = nextIn
	}
}

func (br *bitReader) restoreState(state bitReaderState) {
	br.val = state.val
	br.bitPos = state.bitPos
	br.setInput(state.in, state.nextIn)
}

func (br *bitReader) getAvailableBits() int {
	return br.bitPos
}

func (br *bitReader) remainingBytes() int {
	const kCap = 1 << largeMaxWBits
	availIn := br.getAvailIn()
	if availIn > kCap {
		return kCap
	}
	return availIn + (br.getAvailableBits() >> 3)
}

func (br *bitReader) checkInputAmount() bool {
	return br.nextIn < br.guardIn
}

// BrotliBitReaderLoadBits uses its count argument only in a debug check.
func loadBits(val, newBits uint64, offset int) uint64 {
	return val | (newBits << offset)
}

// The fast unaligned 64-bit path uses the two wider loads only for
// constant widths. readBits24 and readBits32 select the short load.
func (br *bitReader) fillBitWindow(nBits int) {
	bitPos := br.bitPos
	if nBits <= 8 {
		if bitPos <= 8 {
			br.val = loadBits(br.val, binary.LittleEndian.Uint64(br.in[br.nextIn:]), bitPos)
			br.bitPos = bitPos + 56
			br.nextIn += 7
		}
	} else if nBits <= 16 {
		if bitPos <= 16 {
			br.val = loadBits(br.val, binary.LittleEndian.Uint64(br.in[br.nextIn:]), bitPos)
			br.bitPos = bitPos + 48
			br.nextIn += 6
		}
	} else if bitPos <= 32 {
		br.val = loadBits(br.val, uint64(binary.LittleEndian.Uint32(br.in[br.nextIn:])), bitPos)
		br.bitPos = bitPos + 32
		br.nextIn += shortFillBitWindowRead
	}
}

// Limit the refill to BROTLI_SHORT_FILL_BIT_WINDOW_READ bytes.
func (br *bitReader) fillBitWindow16() {
	br.fillBitWindow(17)
}

func (br *bitReader) pullByte() bool {
	if br.nextIn == len(br.in) {
		return false
	}
	br.val = loadBits(br.val, uint64(br.in[br.nextIn]), br.bitPos)
	br.bitPos += 8
	br.nextIn++
	return true
}

func (br *bitReader) getBitsUnmasked() uint64 {
	return br.val
}

func (br *bitReader) get16BitsUnmasked() uint64 {
	br.fillBitWindow(16)
	return br.getBitsUnmasked()
}

func (br *bitReader) getBits(nBits int) uint64 {
	br.fillBitWindow(nBits)
	return br.getBitsUnmasked() & bitMask(nBits)
}

func (br *bitReader) safeGetBits(nBits int) (int, bool) {
	for br.getAvailableBits() < nBits {
		if !br.pullByte() {
			return 0, false
		}
	}
	return int(br.getBitsUnmasked() & bitMask(nBits)), true
}

func (br *bitReader) dropBits(n int) {
	br.bitPos -= n
	br.val >>= n
}

func (br *bitReader) normalize() {
	if br.bitPos < 64 {
		br.val &= bitMask(br.bitPos)
	}
}

func (br *bitReader) unload() {
	unusedBytes := br.getAvailableBits() >> 3
	unusedBits := unusedBytes << 3
	br.nextIn -= unusedBytes
	br.bitPos -= unusedBits
	br.normalize()
}

func (br *bitReader) takeBits(nBits int) int {
	val := br.getBitsUnmasked() & bitMask(nBits)
	br.dropBits(nBits)
	return int(val)
}

// Command, block and distance widths are read from tables.
func (br *bitReader) readBits24(nBits int) int {
	br.fillBitWindow(32)
	return br.takeBits(nBits)
}

func (br *bitReader) readBits32(nBits int) int {
	br.fillBitWindow(32)
	return br.takeBits(nBits)
}

func (br *bitReader) safeReadBits(nBits int) (int, bool) {
	for br.getAvailableBits() < nBits {
		if !br.pullByte() {
			return 0, false
		}
	}
	return br.takeBits(nBits), true
}

func (br *bitReader) safeReadBits32(nBits int) (int, bool) {
	// BrotliSafeReadBits32 takes the same path as BrotliSafeReadBits
	// when the accumulator is 64 bits.
	return br.safeReadBits(nBits)
}

func (br *bitReader) jumpToByteBoundary() bool {
	padBitsCount := br.getAvailableBits() & 7
	padBits := 0
	if padBitsCount != 0 {
		padBits = br.takeBits(padBitsCount)
	}
	br.normalize()
	return padBits == 0
}

func (br *bitReader) dropBytes(num int) {
	br.nextIn += num
}

func (br *bitReader) copyBytes(dest []byte) {
	for br.getAvailableBits() >= 8 && len(dest) > 0 {
		dest[0] = byte(br.getBitsUnmasked())
		br.dropBits(8)
		dest = dest[1:]
	}
	br.normalize()
	if len(dest) > 0 {
		copy(dest, br.in[br.nextIn:])
		br.dropBytes(len(dest))
	}
}
