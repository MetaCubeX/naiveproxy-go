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

func (s *Stream) inflateFastChunk(b *buffers, start int) {
	in := b.next
	last := in + (b.have() - (fastMinInput - 1))
	out := b.put
	beg := out - (start - b.left())
	end := out + (b.left() - (fastMinOutput - 1))
	limit := out + b.left()
	wsize, whave, wnext := s.wsize, s.whave, s.wnext
	if wnext == 0 && whave >= wsize {
		wnext = wsize
	}
	window := s.window
	hold, bits := s.hold, s.bits
	lcode, dcode := s.lencode, s.distcode
	lmask := (uint64(1) << s.lenbits) - 1
	dmask := (uint64(1) << s.distbits) - 1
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
						s.msg = "invalid distance too far back"
						s.mode = bad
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
				s.msg = "invalid distance code"
				s.mode = bad
				break
			}
		} else if op&64 == 0 {
			here = lcode[int(here.val)+(int(hold)&((1<<op)-1))]
			goto dolen
		} else if op&32 != 0 {
			s.mode = blockType
			break
		} else {
			s.msg = "invalid literal/length code"
			s.mode = bad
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

	// have() and left() are derived from the returned offsets.
	b.next = in
	b.put = out
	s.hold = hold
	s.bits = bits
}
