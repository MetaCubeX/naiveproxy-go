// Copyright (C) 1995-2022 Mark Adler
// Modified for Go, see licenses/zlib.txt.
// Go translation of third_party/zlib/contrib/optimizations/inflate.c
// in NaiveProxy v154.0.8037.49-5.

// Package zlib decodes DEFLATE streams and zlib wrappers for HTTP content
// filtering.
package zlib

import "math/bits"

func (strm *Stream) inflateStateCheck() bool {
	// The default allocator is implicit. MEM and SYNC are never entered.
	if strm == nil {
		return true
	}
	state := &strm.state
	if state.strm != strm || state.mode < head || state.mode > bad {
		return true
	}
	return false
}

func (strm *Stream) resetKeep() int {
	if strm.inflateStateCheck() {
		return StreamError
	}
	state := &strm.state
	strm.totalIn = 0
	strm.totalOut = 0
	strm.msg = ""
	if state.wrap != 0 {
		strm.adler = uint32(state.wrap & 1)
	}
	state.mode = head
	state.last = false
	state.dmax = 32768
	state.hold = 0
	state.bits = 0
	state.lencode = state.codes[:]
	state.distcode = state.codes[:]
	state.next = state.codes[:]
	state.back = -1
	return OK
}

func (strm *Stream) Reset() int {
	if strm.inflateStateCheck() {
		return StreamError
	}
	state := &strm.state
	state.wsize = 0
	state.whave = 0
	state.wnext = 0
	return strm.resetKeep()
}

func (strm *Stream) reset2(windowBits int) int {
	if strm.inflateStateCheck() {
		return StreamError
	}
	state := &strm.state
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
	if state.window != nil && state.wbits != windowBits {
		state.window = nil
	}
	state.wrap = wrap
	state.wbits = windowBits
	return strm.Reset()
}

// Init2 initializes a fresh stream. Go embeds the default allocation for
// inflate_state in Stream, so there is no ABI or allocator negotiation.
func (strm *Stream) Init2(windowBits int) int {
	if strm == nil {
		return StreamError
	}
	strm.msg = ""
	state := &strm.state
	state.strm = strm
	state.window = nil
	state.mode = head
	state.check = 1
	ret := strm.reset2(windowBits)
	if ret != OK {
		state.strm = nil
	}
	return ret
}

func (strm *Stream) Init() int {
	return strm.Init2(defWBits)
}

func (state *inflateState) fixedTables() {
	state.lencode = lenfix[:]
	state.lenbits = 9
	state.distcode = distfix[:]
	state.distbits = 5
}

func (strm *Stream) updateWindow(end []byte, count int) {
	state := &strm.state
	if state.window == nil {
		wsize := 1 << state.wbits
		state.window = make([]byte, wsize+chunkCopyChunkSize)
	}
	if state.wsize == 0 {
		state.wsize = 1 << state.wbits
		state.wnext = 0
		state.whave = 0
	}
	if count >= state.wsize {
		copy(state.window, end[len(end)-state.wsize:])
		state.wnext = 0
		state.whave = state.wsize
	} else {
		dist := state.wsize - state.wnext
		if dist > count {
			dist = count
		}
		copy(state.window[state.wnext:], end[len(end)-count:][:dist])
		count -= dist
		if count != 0 {
			copy(state.window, end[len(end)-count:])
			state.wnext = count
			state.whave = state.wsize
		} else {
			state.wnext += dist
			if state.wnext == state.wsize {
				state.wnext = 0
			}
			if state.whave < state.wsize {
				state.whave += dist
			}
		}
	}
}

// next and put stand in for next_in and next_out and stay local to this
// call. LOAD computes avail_in and avail_out from those offsets, including
// any bytes returned by inflate_fast_chunk_. Only hold and bits persist.
type buffers struct {
	src, dst   []byte
	next, put  int
	have, left int
	hold       uint64
	bits       int
}

func (b *buffers) load(state *inflateState) {
	b.left = len(b.dst) - b.put
	b.have = len(b.src) - b.next
	b.hold = state.hold
	b.bits = state.bits
}

func (b *buffers) restore(state *inflateState) {
	state.hold = b.hold
	state.bits = b.bits
}

func (b *buffers) initBits() {
	b.hold = 0
	b.bits = 0
}

func (b *buffers) pullByte() bool {
	if b.have == 0 {
		return false
	}
	b.have--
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
func (strm *Stream) Inflate(input, output []byte) (used, written, status int) {
	if strm.inflateStateCheck() || output == nil {
		return 0, 0, StreamError
	}
	state := &strm.state
	if state.mode == blockType {
		state.mode = typeDo
	}
	b := buffers{src: input, dst: output}
	b.load(state)
	in := b.have
	out := b.left
	ret := OK
	for {
		switch state.mode {
		case head:
			if state.wrap == 0 {
				state.mode = typeDo
				break
			}
			if !b.needBits(16) {
				goto infLeave
			}
			if ((b.peekBits(8)<<8)+int(b.hold>>8))%31 != 0 {
				strm.msg = "incorrect header check"
				state.mode = bad
				break
			}
			if b.peekBits(4) != deflated {
				strm.msg = "unknown compression method"
				state.mode = bad
				break
			}
			b.dropBits(4)
			length := b.peekBits(4) + 8
			if state.wbits == 0 {
				state.wbits = length
			}
			if length > 15 || length > state.wbits {
				strm.msg = "invalid window size"
				state.mode = bad
				break
			}
			state.dmax = 1 << length
			state.check = adler32(0, nil)
			strm.adler = state.check
			if b.hold&0x200 != 0 {
				state.mode = dictID
			} else {
				state.mode = blockType
			}
			b.initBits()

		case dictID:
			if !b.needBits(32) {
				goto infLeave
			}
			state.check = bits.ReverseBytes32(uint32(b.hold))
			strm.adler = state.check
			b.initBits()
			state.mode = dict
			fallthrough
		case dict:
			// The outbound never calls inflateSetDictionary.
			b.restore(state)
			return b.next, b.put, NeedDict

		case blockType, typeDo:
			if state.last {
				b.byteBits()
				state.mode = check
				break
			}
			if !b.needBits(3) {
				goto infLeave
			}
			state.last = b.peekBits(1) != 0
			b.dropBits(1)
			switch b.peekBits(2) {
			case 0:
				state.mode = stored
			case 1:
				state.fixedTables()
				state.mode = lenStart
			case 2:
				state.mode = table
			case 3:
				strm.msg = "invalid block type"
				state.mode = bad
			}
			b.dropBits(2)

		case stored:
			b.byteBits()
			if !b.needBits(32) {
				goto infLeave
			}
			if b.hold&0xffff != ((b.hold >> 16) ^ 0xffff) {
				strm.msg = "invalid stored block lengths"
				state.mode = bad
				break
			}
			state.length = b.peekBits(16)
			b.initBits()
			state.mode = copyStart
			fallthrough
		case copyStart:
			state.mode = copying
			fallthrough
		case copying:
			copyCount := state.length
			if copyCount != 0 {
				if copyCount > b.have {
					copyCount = b.have
				}
				if copyCount > b.left {
					copyCount = b.left
				}
				if copyCount == 0 {
					goto infLeave
				}
				copy(output[b.put:], input[b.next:b.next+copyCount])
				b.have -= copyCount
				b.next += copyCount
				b.left -= copyCount
				b.put += copyCount
				state.length -= copyCount
				break
			}
			state.mode = blockType

		case table:
			if !b.needBits(14) {
				goto infLeave
			}
			state.nlen = b.peekBits(5) + 257
			b.dropBits(5)
			state.ndist = b.peekBits(5) + 1
			b.dropBits(5)
			state.ncode = b.peekBits(4) + 4
			b.dropBits(4)
			if state.nlen > 286 || state.ndist > 30 {
				strm.msg = "too many length or distance symbols"
				state.mode = bad
				break
			}
			state.have = 0
			state.mode = lenLens
			fallthrough
		case lenLens:
			for state.have < state.ncode {
				if !b.needBits(3) {
					goto infLeave
				}
				state.lens[order[state.have]] = uint16(b.peekBits(3))
				state.have++
				b.dropBits(3)
			}
			for state.have < 19 {
				state.lens[order[state.have]] = 0
				state.have++
			}
			state.next = state.codes[:]
			state.lencode = state.next
			state.distcode = state.next
			state.lenbits = 7
			ret = inflateTable(codes, state.lens[:19], &state.next, &state.lenbits, state.work[:])
			if ret != 0 {
				strm.msg = "invalid code lengths set"
				state.mode = bad
				break
			}
			state.have = 0
			state.mode = codeLens
			fallthrough
		case codeLens:
			for state.have < state.nlen+state.ndist {
				var here code
				for {
					here = state.lencode[b.peekBits(state.lenbits)]
					if int(here.bits) <= b.bits {
						break
					}
					if !b.pullByte() {
						goto infLeave
					}
				}

				if here.val < 16 {
					b.dropBits(int(here.bits))
					state.lens[state.have] = here.val
					state.have++
				} else {
					var length uint16
					var copyCount int
					if here.val == 16 {
						if !b.needBits(int(here.bits) + 2) {
							goto infLeave
						}
						b.dropBits(int(here.bits))
						if state.have == 0 {
							strm.msg = "invalid bit length repeat"
							state.mode = bad
							break
						}
						length = state.lens[state.have-1]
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
					if state.have+copyCount > state.nlen+state.ndist {
						strm.msg = "invalid bit length repeat"
						state.mode = bad
						break
					}
					for ; copyCount > 0; copyCount-- {
						state.lens[state.have] = length
						state.have++
					}
				}
			}
			if state.mode == bad {
				break
			}
			if state.lens[256] == 0 {
				strm.msg = "invalid code -- missing end-of-block"
				state.mode = bad
				break
			}
			// These root widths determine ENOUGH_LENS and ENOUGH_DISTS in inftrees.h.
			state.next = state.codes[:]
			state.lencode = state.next
			state.lenbits = 10
			ret = inflateTable(lens, state.lens[:state.nlen], &state.next, &state.lenbits, state.work[:])
			if ret != 0 {
				strm.msg = "invalid literal/lengths set"
				state.mode = bad
				break
			}
			state.distcode = state.next
			state.distbits = 9
			ret = inflateTable(dists, state.lens[state.nlen:state.nlen+state.ndist], &state.next, &state.distbits, state.work[:])
			if ret != 0 {
				strm.msg = "invalid distances set"
				state.mode = bad
				break
			}
			state.mode = lenStart
			fallthrough
		case lenStart:
			state.mode = lengthCode
			fallthrough
		case lengthCode:
			if b.have >= fastMinInput && b.left >= fastMinOutput {
				b.restore(state)
				strm.inflateFastChunk(&b, out)
				b.load(state)
				if state.mode == blockType {
					state.back = -1
				}
				break
			}
			state.back = 0
			var here code
			for {
				here = state.lencode[b.peekBits(state.lenbits)]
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
					here = state.lencode[int(last.val)+(b.peekBits(int(last.bits+last.op))>>last.bits)]
					if int(last.bits+here.bits) <= b.bits {
						break
					}
					if !b.pullByte() {
						goto infLeave
					}
				}
				b.dropBits(int(last.bits))
				state.back += int(last.bits)
			}
			b.dropBits(int(here.bits))
			state.back += int(here.bits)

			state.length = int(here.val)
			if here.op == 0 {
				state.mode = literal
				break
			}
			if here.op&32 != 0 {
				state.back = -1
				state.mode = blockType
				break
			}
			if here.op&64 != 0 {
				strm.msg = "invalid literal/length code"
				state.mode = bad
				break
			}
			state.extra = int(here.op & 15)
			state.mode = lenExt
			fallthrough
		case lenExt:
			if state.extra != 0 {
				if !b.needBits(state.extra) {
					goto infLeave
				}
				state.length += b.peekBits(state.extra)
				b.dropBits(state.extra)
				state.back += state.extra
			}
			state.was = state.length
			state.mode = distCode
			fallthrough
		case distCode:
			var here code
			for {
				here = state.distcode[b.peekBits(state.distbits)]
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
					here = state.distcode[int(last.val)+(b.peekBits(int(last.bits+last.op))>>last.bits)]
					if int(last.bits+here.bits) <= b.bits {
						break
					}
					if !b.pullByte() {
						goto infLeave
					}
				}
				b.dropBits(int(last.bits))
				state.back += int(last.bits)
			}
			b.dropBits(int(here.bits))
			state.back += int(here.bits)

			if here.op&64 != 0 {
				strm.msg = "invalid distance code"
				state.mode = bad
				break
			}
			state.offset = int(here.val)
			state.extra = int(here.op & 15)
			state.mode = distExt
			fallthrough
		case distExt:
			if state.extra != 0 {
				if !b.needBits(state.extra) {
					goto infLeave
				}
				state.offset += b.peekBits(state.extra)
				b.dropBits(state.extra)
				state.back += state.extra
			}
			state.mode = match
			fallthrough
		case match:
			if b.left == 0 {
				goto infLeave
			}
			copyCount := out - b.left
			if state.offset > copyCount {
				copyCount = state.offset - copyCount
				if copyCount > state.whave {
					strm.msg = "invalid distance too far back"
					state.mode = bad
					break
				}
				var from []byte
				if copyCount > state.wnext {
					copyCount -= state.wnext
					from = state.window[state.wsize-copyCount:]
				} else {
					from = state.window[state.wnext-copyCount:]
				}
				if copyCount > state.length {
					copyCount = state.length
				}
				if copyCount > b.left {
					copyCount = b.left
				}
				b.put = chunkCopySafe(output, b.put, from, copyCount, b.put+b.left)
			} else {
				copyCount = state.length
				if copyCount > b.left {
					copyCount = b.left
				}
				b.put = chunkCopyLappedSafe(output, b.put, state.offset, copyCount, b.put+b.left)
			}
			b.left -= copyCount
			state.length -= copyCount
			if state.length == 0 {
				state.mode = lengthCode
			}

		case literal:
			if b.left == 0 {
				goto infLeave
			}
			output[b.put] = byte(state.length)
			b.put++
			b.left--
			state.mode = lengthCode

		case check:
			if state.wrap != 0 {
				if !b.needBits(32) {
					goto infLeave
				}
				out -= b.left
				strm.totalOut += uint64(out)
				if state.wrap&4 != 0 && out != 0 {
					state.check = adler32(state.check, output[b.put-out:b.put])
					strm.adler = state.check
				}
				out = b.left
				if state.wrap&4 != 0 && bits.ReverseBytes32(uint32(b.hold)) != state.check {
					strm.msg = "incorrect data check"
					state.mode = bad
					break
				}
				b.initBits()
			}
			state.mode = length
			fallthrough
		case length:
			// GzipSourceStream consumes the gzip trailer outside inflate().
			state.mode = done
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
	// As in inf_leave, CHECK may already have accounted for the output.
	b.restore(state)
	if state.wsize != 0 || (out != b.left && state.mode < bad) {
		strm.updateWindow(output[:b.put], out-b.left)
	}
	in -= b.have
	out -= b.left
	strm.totalIn += uint64(in)
	strm.totalOut += uint64(out)
	if state.wrap&4 != 0 && out != 0 {
		state.check = adler32(state.check, output[b.put-out:b.put])
		strm.adler = state.check
	}
	strm.dataType = state.bits
	if state.last {
		strm.dataType += 64
	}
	if state.mode == blockType {
		strm.dataType += 128
	}
	if state.mode == lenStart || state.mode == copyStart {
		strm.dataType += 256
	}
	if in == 0 && out == 0 && ret == OK {
		ret = BufError
	}
	return b.next, b.put, ret
}
