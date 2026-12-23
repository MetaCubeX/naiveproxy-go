// Copyright (C) 1995-2026 Mark Adler
// Copyright (C) 2017 ARM, Inc.
// Copyright 2023 The Chromium Authors
// Modified for Go, see licenses/zlib.txt.
// Go translation of third_party/zlib/contrib/optimizations/inffast_chunk.{h,c}
// in NaiveProxy v154.0.8037.49-5.

package zlib

const (
	fastMinInput  = 15
	fastMinOutput = 260
)

// REFILL leaves the high partial byte in place for the next read.
func refill(src []byte, in int, hold uint64, bits int) (int, uint64, int) {
	hold |= read64LE(src[in:]) << bits
	in += 7
	in -= bits >> 3
	bits |= 56
	return in, hold, bits
}

func (strm *Stream) inflateFastChunk(b *buffers, start int) {
	state := &strm.state
	in := b.next
	last := in + (b.have - (fastMinInput - 1))
	out := b.put
	beg := out - (start - b.left)
	end := out + (b.left - (fastMinOutput - 1))
	limit := out + b.left
	wsize, whave, wnext := state.wsize, state.whave, state.wnext
	if wnext == 0 && whave >= wsize {
		wnext = wsize
	}
	window := state.window
	hold, bits := state.hold, state.bits
	lcode, dcode := state.lencode, state.distcode
	lmask := (uint64(1) << state.lenbits) - 1
	dmask := (uint64(1) << state.distbits) - 1
	for {
		in, hold, bits = refill(b.src, in, hold, bits)
		here := lcode[hold&lmask]
		if here.op == 0 {
			b.dst[out] = byte(here.val)
			out++
			hold >>= here.bits
			bits -= int(here.bits)
			here = lcode[hold&lmask]
			if here.op == 0 {
				b.dst[out] = byte(here.val)
				out++
				hold >>= here.bits
				bits -= int(here.bits)
				here = lcode[hold&lmask]
			}
		}
	dolen:
		op := int(here.bits)
		hold >>= op
		bits -= op
		op = int(here.op)
		if op == 0 {
			b.dst[out] = byte(here.val)
			out++
		} else if op&16 != 0 {
			length := int(here.val)
			op &= 15
			if op != 0 {
				length += int(hold) & ((1 << op) - 1)
				hold >>= op
				bits -= op
			}
			here = dcode[hold&dmask]
		dodist:
			op = int(here.bits)
			hold >>= op
			bits -= op
			op = int(here.op)
			if op&16 != 0 {
				dist := int(here.val)
				op &= 15
				if bits < op {
					in, hold, bits = refill(b.src, in, hold, bits)
				}
				dist += int(hold) & ((1 << op) - 1)
				hold >>= op
				bits -= op
				op = out - beg
				if dist > op {
					op = dist - op
					if op > whave {
						strm.msg = "invalid distance too far back"
						state.mode = bad
						break
					}
					from := window
					if wnext >= op {
						from = from[wnext-op:]
					} else {
						op -= wnext
						from = from[wsize-op:]
						if op < length {
							length -= op
							out = chunkCopySafe(b.dst, out, from, op, limit)
							from = window
							op = wnext
						}
					}
					if op < length {
						out = chunkCopySafe(b.dst, out, from, op, limit)
						length -= op
						out = chunkUnrollRelaxed(b.dst, out, &dist, &length)
						out = chunkCopySafeUgly(b.dst, out, dist, length, limit)
					} else {
						out = chunkCopySafe(b.dst, out, from, length, limit)
					}
				} else {
					out = chunkCopyLappedRelaxed(b.dst, out, dist, length)
				}
			} else if op&64 == 0 {
				here = dcode[int(here.val)+(int(hold)&((1<<op)-1))]
				goto dodist
			} else {
				strm.msg = "invalid distance code"
				state.mode = bad
				break
			}
		} else if op&64 == 0 {
			here = lcode[int(here.val)+(int(hold)&((1<<op)-1))]
			goto dolen
		} else if op&32 != 0 {
			state.mode = blockType
			break
		} else {
			strm.msg = "invalid literal/length code"
			state.mode = bad
			break
		}
		if in >= last || out >= end {
			break
		}
	}
	unused := bits >> 3
	in -= unused
	bits -= unused << 3
	hold &= (1 << bits) - 1

	b.next = in
	b.put = out
	// Signed offsets cover both sides of the unsigned comparisons
	// with last and end in inflate_fast_chunk_.
	b.have = (fastMinInput - 1) + (last - in)
	b.left = (fastMinOutput - 1) + (end - out)
	state.hold = hold
	state.bits = bits
}
