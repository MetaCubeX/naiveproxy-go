// Copyright (C) 1995-2022 Mark Adler
// Modified for Go, see licenses/zlib.txt.
// Go translation of third_party/zlib/contrib/optimizations/inflate.c
// in NaiveProxy v154.0.8037.49-5.

// Package zlib decodes DEFLATE streams and zlib wrappers for HTTP content
// filtering.
package zlib

import "math/bits"

func (s *Stream) inflateStateCheck() bool {
	// The state is embedded in Stream. There are no allocator callbacks
	// or back-pointer to check, and MEM and SYNC are never entered.
	if s == nil {
		return true
	}
	if s.mode < head || s.mode > bad {
		return true
	}
	return false
}

func (s *Stream) resetKeep() int {
	if s.inflateStateCheck() {
		return StreamError
	}
	s.totalIn = 0
	s.totalOut = 0
	s.msg = ""
	if s.wrap != 0 {
		s.adler = uint32(s.wrap & 1)
	}
	s.mode = head
	s.last = false
	s.dmax = 32768
	s.hold = 0
	s.bits = 0
	s.lencode = s.codes[:]
	s.distcode = s.codes[:]
	s.next = s.codes[:]
	s.back = -1
	return OK
}

func (s *Stream) Reset() int {
	if s.inflateStateCheck() {
		return StreamError
	}
	s.wsize = 0
	s.whave = 0
	s.wnext = 0
	return s.resetKeep()
}

func (s *Stream) reset2(windowBits int) int {
	if s.inflateStateCheck() {
		return StreamError
	}
	var wrap int
	if windowBits < 0 {
		if windowBits < -15 {
			return StreamError
		}
		wrap = 0
		windowBits = -windowBits
	} else {
		// Only the zlib wrapper and raw DEFLATE are requested by Chromium.
		wrap = (windowBits >> 4) + 5
	}
	if windowBits != 0 && (windowBits < 8 || windowBits > 15) {
		return StreamError
	}
	if s.window != nil && s.wbits != windowBits {
		s.window = nil
	}
	s.wrap = wrap
	s.wbits = windowBits
	return s.Reset()
}

func NewStream(windowBits int) *Stream {
	// inflateInit2_ receives the matching z_stream ABI and the default
	// allocator on every call from the HTTP filter.
	s := new(Stream)
	s.mode = head
	s.check = 1
	ret := s.reset2(windowBits)
	if ret != OK {
		return nil
	}
	return s
}

func (s *Stream) fixedTables() {
	s.lencode = lenfix[:]
	s.lenbits = 9
	s.distcode = distfix[:]
	s.distbits = 5
}

func (s *Stream) updateWindow(end []byte, count int) {
	if s.window == nil {
		wsize := 1 << s.wbits
		s.window = make([]byte, wsize+chunkCopyChunkSize)
	}
	if s.wsize == 0 {
		s.wsize = 1 << s.wbits
		s.wnext = 0
		s.whave = 0
	}
	if count >= s.wsize {
		copy(s.window, end[len(end)-s.wsize:])
		s.wnext = 0
		s.whave = s.wsize
	} else {
		dist := s.wsize - s.wnext
		if dist > count {
			dist = count
		}
		copy(s.window[s.wnext:], end[len(end)-count:][:dist])
		count -= dist
		if count != 0 {
			copy(s.window, end[len(end)-count:])
			s.wnext = count
			s.whave = s.wsize
		} else {
			s.wnext += dist
			if s.wnext == s.wsize {
				s.wnext = 0
			}
			if s.whave < s.wsize {
				s.whave += dist
			}
		}
	}
}

// LOAD and RESTORE carry next and put as indices into the caller's
// slices. The bit accumulator alone survives a call to Inflate.
type buffers struct {
	src, dst  []byte
	next, put int
	hold      uint64
	bits      int
}

func (b *buffers) load(s *Stream) {
	b.hold = s.hold
	b.bits = s.bits
}

func (b *buffers) restore(s *Stream) {
	s.hold = b.hold
	s.bits = b.bits
}

func (b *buffers) have() int { return len(b.src) - b.next }
func (b *buffers) left() int { return len(b.dst) - b.put }

func (b *buffers) initBits() {
	b.hold = 0
	b.bits = 0
}

func (b *buffers) pullByte() bool {
	if b.have() == 0 {
		return false
	}
	b.hold += uint64(b.src[b.next]) << b.bits
	b.next++
	b.bits += 8
	return true
}

func (b *buffers) needBits(n int) bool {
	for b.bits < n {
		if !b.pullByte() {
			return false
		}
	}
	return true
}

// BITS(n) reads without advancing the accumulator.
func (b *buffers) peekBits(n int) int { return int(b.hold & ((1 << n) - 1)) }

func (b *buffers) dropBits(n int) {
	b.hold >>= n
	b.bits -= n
}

func (b *buffers) byteBits() {
	b.hold >>= b.bits & 7
	b.bits -= b.bits & 7
}

var order = [19]uint16{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

// Inflate runs the Z_NO_FLUSH path of inflate(). The caller retains both
// buffers, including unread input whenever output becomes full. A nil
// output is Z_NULL, distinct from a non-nil buffer with avail_out == 0.
func (s *Stream) Inflate(input, output []byte) (used, written, status int) {
	if s.inflateStateCheck() || output == nil {
		return 0, 0, StreamError
	}
	if s.mode == blockType {
		s.mode = typeDo
	}
	b := buffers{src: input, dst: output}
	b.load(s)
	in := b.have()
	out := b.left()
	ret := OK
	for {
		switch s.mode {
		case head:
			if s.wrap == 0 {
				s.mode = typeDo
				break
			}
			if !b.needBits(16) {
				goto infLeave
			}
			if ((b.peekBits(8)<<8)+int(b.hold>>8))%31 != 0 {
				s.msg = "incorrect header check"
				s.mode = bad
				break
			}
			if b.peekBits(4) != 8 {
				s.msg = "unknown compression method"
				s.mode = bad
				break
			}
			b.dropBits(4)
			length := b.peekBits(4) + 8
			if s.wbits == 0 {
				s.wbits = length
			}
			if length > 15 || length > s.wbits {
				s.msg = "invalid window size"
				s.mode = bad
				break
			}
			s.dmax = 1 << length
			s.check = adler32(0, nil)
			s.adler = s.check
			if b.hold&0x200 != 0 {
				s.mode = dictID
			} else {
				s.mode = blockType
			}
			b.initBits()

		case dictID:
			if !b.needBits(32) {
				goto infLeave
			}
			s.check = bits.ReverseBytes32(uint32(b.hold))
			s.adler = s.check
			b.initBits()
			s.mode = dict
			fallthrough
		case dict:
			// The outbound never calls inflateSetDictionary.
			b.restore(s)
			return b.next, b.put, NeedDict

		case blockType, typeDo:
			if s.last {
				b.byteBits()
				s.mode = check
				break
			}
			if !b.needBits(3) {
				goto infLeave
			}
			s.last = b.peekBits(1) != 0
			b.dropBits(1)
			switch b.peekBits(2) {
			case 0:
				s.mode = stored
			case 1:
				s.fixedTables()
				s.mode = lenStart
			case 2:
				s.mode = table
			case 3:
				s.msg = "invalid block type"
				s.mode = bad
			}
			b.dropBits(2)

		case stored:
			b.byteBits()
			if !b.needBits(32) {
				goto infLeave
			}
			if b.hold&0xffff != ((b.hold >> 16) ^ 0xffff) {
				s.msg = "invalid stored block lengths"
				s.mode = bad
				break
			}
			s.length = b.peekBits(16)
			b.initBits()
			s.mode = copyStart
			fallthrough
		case copyStart:
			s.mode = copying
			fallthrough
		case copying:
			copyCount := s.length
			if copyCount != 0 {
				if copyCount > b.have() {
					copyCount = b.have()
				}
				if copyCount > b.left() {
					copyCount = b.left()
				}
				if copyCount == 0 {
					goto infLeave
				}
				copy(output[b.put:], input[b.next:b.next+copyCount])
				b.next += copyCount
				b.put += copyCount
				s.length -= copyCount
				break
			}
			s.mode = blockType

		case table:
			if !b.needBits(14) {
				goto infLeave
			}
			s.nlen = b.peekBits(5) + 257
			b.dropBits(5)
			s.ndist = b.peekBits(5) + 1
			b.dropBits(5)
			s.ncode = b.peekBits(4) + 4
			b.dropBits(4)
			if s.nlen > 286 || s.ndist > 30 {
				s.msg = "too many length or distance symbols"
				s.mode = bad
				break
			}
			s.have = 0
			s.mode = lenLens
			fallthrough
		case lenLens:
			for s.have < s.ncode {
				if !b.needBits(3) {
					goto infLeave
				}
				s.lens[order[s.have]] = uint16(b.peekBits(3))
				s.have++
				b.dropBits(3)
			}
			for s.have < 19 {
				s.lens[order[s.have]] = 0
				s.have++
			}
			s.next = s.codes[:]
			s.lencode = s.next
			s.distcode = s.next
			s.lenbits = 7
			ret = inflateTable(codes, s.lens[:19], &s.next, &s.lenbits, s.work[:])
			if ret != 0 {
				s.msg = "invalid code lengths set"
				s.mode = bad
				break
			}
			s.have = 0
			s.mode = codeLens
			fallthrough
		case codeLens:
			for s.have < s.nlen+s.ndist {
				var here code
				for {
					here = s.lencode[b.peekBits(s.lenbits)]
					if int(here.bits) <= b.bits {
						break
					}
					if !b.pullByte() {
						goto infLeave
					}
				}

				if here.val < 16 {
					b.dropBits(int(here.bits))
					s.lens[s.have] = here.val
					s.have++
				} else {
					var length uint16
					var copyCount int
					if here.val == 16 {
						if !b.needBits(int(here.bits) + 2) {
							goto infLeave
						}
						b.dropBits(int(here.bits))
						if s.have == 0 {
							s.msg = "invalid bit length repeat"
							s.mode = bad
							break
						}
						length = s.lens[s.have-1]
						copyCount = 3 + b.peekBits(2)
						b.dropBits(2)
					} else if here.val == 17 {
						if !b.needBits(int(here.bits) + 3) {
							goto infLeave
						}
						b.dropBits(int(here.bits))
						length = 0
						copyCount = 3 + b.peekBits(3)
						b.dropBits(3)
					} else {
						if !b.needBits(int(here.bits) + 7) {
							goto infLeave
						}
						b.dropBits(int(here.bits))
						length = 0
						copyCount = 11 + b.peekBits(7)
						b.dropBits(7)
					}
					if s.have+copyCount > s.nlen+s.ndist {
						s.msg = "invalid bit length repeat"
						s.mode = bad
						break
					}
					for ; copyCount > 0; copyCount-- {
						s.lens[s.have] = length
						s.have++
					}
				}
			}
			if s.mode == bad {
				break
			}
			if s.lens[256] == 0 {
				s.msg = "invalid code -- missing end-of-block"
				s.mode = bad
				break
			}
			s.next = s.codes[:]
			s.lencode = s.next
			s.lenbits = 10
			ret = inflateTable(lens, s.lens[:s.nlen], &s.next, &s.lenbits, s.work[:])
			if ret != 0 {
				s.msg = "invalid literal/lengths set"
				s.mode = bad
				break
			}
			s.distcode = s.next
			s.distbits = 9
			ret = inflateTable(dists, s.lens[s.nlen:s.nlen+s.ndist], &s.next, &s.distbits, s.work[:])
			if ret != 0 {
				s.msg = "invalid distances set"
				s.mode = bad
				break
			}
			s.mode = lenStart
			fallthrough
		case lenStart:
			s.mode = lengthCode
			fallthrough
		case lengthCode:
			if b.have() >= fastMinInput && b.left() >= fastMinOutput {
				b.restore(s)
				s.inflateFastChunk(&b, out)
				b.load(s)
				if s.mode == blockType {
					s.back = -1
				}
				break
			}
			s.back = 0
			var here code
			for {
				here = s.lencode[b.peekBits(s.lenbits)]
				if int(here.bits) <= b.bits {
					break
				}
				if !b.pullByte() {
					goto infLeave
				}
			}
			if here.op != 0 && here.op&0xf0 == 0 {
				last := here
				for {
					here = s.lencode[int(last.val)+(b.peekBits(int(last.bits+last.op))>>last.bits)]
					if int(last.bits+here.bits) <= b.bits {
						break
					}
					if !b.pullByte() {
						goto infLeave
					}
				}
				b.dropBits(int(last.bits))
				s.back += int(last.bits)
			}
			b.dropBits(int(here.bits))
			s.back += int(here.bits)

			s.length = int(here.val)
			if here.op == 0 {
				s.mode = literal
				break
			}
			if here.op&32 != 0 {
				s.back = -1
				s.mode = blockType
				break
			}
			if here.op&64 != 0 {
				s.msg = "invalid literal/length code"
				s.mode = bad
				break
			}
			s.extra = int(here.op & 15)
			s.mode = lenExt
			fallthrough
		case lenExt:
			if s.extra != 0 {
				if !b.needBits(s.extra) {
					goto infLeave
				}
				s.length += b.peekBits(s.extra)
				b.dropBits(s.extra)
				s.back += s.extra
			}
			s.was = s.length
			s.mode = distCode
			fallthrough
		case distCode:
			var here code
			for {
				here = s.distcode[b.peekBits(s.distbits)]
				if int(here.bits) <= b.bits {
					break
				}
				if !b.pullByte() {
					goto infLeave
				}
			}
			if here.op&0xf0 == 0 {
				last := here
				for {
					here = s.distcode[int(last.val)+(b.peekBits(int(last.bits+last.op))>>last.bits)]
					if int(last.bits+here.bits) <= b.bits {
						break
					}
					if !b.pullByte() {
						goto infLeave
					}
				}
				b.dropBits(int(last.bits))
				s.back += int(last.bits)
			}
			b.dropBits(int(here.bits))
			s.back += int(here.bits)

			if here.op&64 != 0 {
				s.msg = "invalid distance code"
				s.mode = bad
				break
			}
			s.offset = int(here.val)
			s.extra = int(here.op & 15)
			s.mode = distExt
			fallthrough
		case distExt:
			if s.extra != 0 {
				if !b.needBits(s.extra) {
					goto infLeave
				}
				s.offset += b.peekBits(s.extra)
				b.dropBits(s.extra)
				s.back += s.extra
			}
			s.mode = match
			fallthrough
		case match:
			if b.left() == 0 {
				goto infLeave
			}
			copyCount := out - b.left()
			if s.offset > copyCount {
				copyCount = s.offset - copyCount
				if copyCount > s.whave {
					s.msg = "invalid distance too far back"
					s.mode = bad
					break
				}
				var from []byte
				if copyCount > s.wnext {
					copyCount -= s.wnext
					from = s.window[s.wsize-copyCount:]
				} else {
					from = s.window[s.wnext-copyCount:]
				}
				if copyCount > s.length {
					copyCount = s.length
				}
				if copyCount > b.left() {
					copyCount = b.left()
				}
				b.put = chunkCopySafe(output, b.put, from, copyCount, len(output))
			} else {
				copyCount = s.length
				if copyCount > b.left() {
					copyCount = b.left()
				}
				b.put = chunkCopyLappedSafe(output, b.put, s.offset, copyCount, len(output))
			}
			s.length -= copyCount
			if s.length == 0 {
				s.mode = lengthCode
			}

		case literal:
			if b.left() == 0 {
				goto infLeave
			}
			output[b.put] = byte(s.length)
			b.put++
			s.mode = lengthCode

		case check:
			if s.wrap != 0 {
				if !b.needBits(32) {
					goto infLeave
				}
				out -= b.left()
				s.totalOut += uint64(out)
				if s.wrap&4 != 0 && out != 0 {
					s.check = adler32(s.check, output[b.put-out:b.put])
					s.adler = s.check
				}
				out = b.left()
				if s.wrap&4 != 0 && bits.ReverseBytes32(uint32(b.hold)) != s.check {
					s.msg = "incorrect data check"
					s.mode = bad
					break
				}
				b.initBits()
			}
			s.mode = length
			fallthrough
		case length:
			// GzipSourceStream consumes the gzip trailer outside inflate().
			s.mode = done
			fallthrough
		case done:
			ret = StreamEnd
			goto infLeave

		case bad:
			ret = DataError
			goto infLeave
		default:
			return b.next, b.put, StreamError
		}
	}
infLeave:
	b.restore(s)
	if s.wsize != 0 || (out != b.left() && s.mode < bad) {
		s.updateWindow(output[:b.put], out-b.left())
	}
	in -= b.have()
	out -= b.left()
	s.totalIn += uint64(in)
	s.totalOut += uint64(out)
	if s.wrap&4 != 0 && out != 0 {
		s.check = adler32(s.check, output[b.put-out:b.put])
		s.adler = s.check
	}
	s.dataType = s.bits
	if s.last {
		s.dataType += 64
	}
	if s.mode == blockType {
		s.dataType += 128
	}
	if s.mode == lenStart || s.mode == copyStart {
		s.dataType += 256
	}
	if in == 0 && out == 0 && ret == OK {
		ret = BufError
	}
	return b.next, b.put, ret
}
