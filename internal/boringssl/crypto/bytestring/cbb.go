// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/bytestring/cbb.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package bytestring

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/bits"
	"sort"
	"strconv"
)

type cbbBuffer struct {
	buf               []byte
	length            int
	canResize, failed bool
}

type cbbChild struct {
	base          *cbbBuffer
	offset        int
	pendingLenLen uint8
	pendingIsASN1 bool
}

// CBB shares a single buffer across a stack of length-prefixed children.
// An active CBB must not be copied.
type CBB struct {
	child   *CBB
	isChild bool
	base    cbbBuffer
	link    cbbChild
}

func (b *CBB) Zero() { *b = CBB{} }

func (b *CBB) init(buf []byte, canResize bool) {
	b.isChild = false
	b.child = nil
	b.base.buf = buf
	b.base.length = 0
	b.base.canResize = canResize
	b.base.failed = false
}

func (b *CBB) Init(initialCapacity int) bool {
	b.Zero()
	if initialCapacity < 0 {
		return false
	}
	b.init(make([]byte, initialCapacity), true)
	return true
}

func (b *CBB) InitFixed(buf []byte) bool {
	b.Zero()
	b.init(buf, false)
	return true
}

func (b *CBB) Cleanup() {
	if b.isChild {
		return
	}
	if b.base.canResize {
		b.base.buf = nil
	}
}

func (base *cbbBuffer) reserve(out *[]byte, n int) bool {
	if base == nil {
		return false
	}
	newlen := base.length + n
	if newlen < base.length {
		goto err
	}
	if newlen > len(base.buf) {
		if !base.canResize {
			goto err
		}
		newcap := len(base.buf) * 2
		if newcap < len(base.buf) || newcap < newlen {
			newcap = newlen
		}
		newbuf := make([]byte, newcap)
		copy(newbuf, base.buf)
		base.buf = newbuf
	}
	if out != nil {
		*out = base.buf[base.length:newlen:newlen]
	}
	return true

err:
	base.failed = true
	return false
}

func (base *cbbBuffer) add(out *[]byte, n int) bool {
	if !base.reserve(out, n) {
		return false
	}
	base.length += n
	return true
}

func (b *CBB) Finish(out *[]byte) bool {
	if b.isChild {
		return false
	}
	if !b.Flush() {
		return false
	}
	if b.base.canResize && out == nil {
		return false
	}
	if out != nil {
		n := b.base.length
		*out = b.base.buf[:n:n]
	}
	b.base.buf = nil
	b.Cleanup()
	return true
}

func (b *CBB) getBase() *cbbBuffer {
	if b.isChild {
		return b.link.base
	}
	return &b.base
}

func (b *CBB) onError() {
	b.getBase().failed = true
	b.child = nil
}

func (b *CBB) Flush() bool {
	base := b.getBase()
	if base == nil || base.failed {
		return false
	}
	if b.child == nil {
		return true
	}
	child := &b.child.link
	childStart := child.offset + int(child.pendingLenLen)
	var length int
	if !b.child.Flush() {
		goto err
	}
	if childStart < child.offset || base.length < childStart {
		goto err
	}
	length = base.length - childStart

	if child.pendingIsASN1 {
		var lenLen uint8
		var initialLengthByte byte
		if uint64(length) > 0xfffffffe {
			goto err
		} else if length > 0xffffff {
			lenLen = 5
			initialLengthByte = 0x80 | 4
		} else if length > 0xffff {
			lenLen = 4
			initialLengthByte = 0x80 | 3
		} else if length > 0xff {
			lenLen = 3
			initialLengthByte = 0x80 | 2
		} else if length > 0x7f {
			lenLen = 2
			initialLengthByte = 0x80 | 1
		} else {
			lenLen = 1
			initialLengthByte = byte(length)
			length = 0
		}
		if lenLen != 1 {
			extraBytes := int(lenLen - 1)
			if !base.add(nil, extraBytes) {
				goto err
			}
			copy(base.buf[childStart+extraBytes:], base.buf[childStart:childStart+length])
		}
		base.buf[child.offset] = initialLengthByte
		child.offset++
		child.pendingLenLen = lenLen - 1
	}
	for i := int(child.pendingLenLen) - 1; i >= 0; i-- {
		base.buf[child.offset+i] = byte(length)
		length >>= 8
	}
	if length != 0 {
		goto err
	}
	child.base = nil
	b.child = nil
	return true

err:
	b.onError()
	return false
}

func (b *CBB) Data() []byte {
	if b.child != nil {
		panic("unflushed child")
	}
	if b.isChild {
		start := b.link.offset + int(b.link.pendingLenLen)
		return b.link.base.buf[start:b.link.base.length:b.link.base.length]
	}
	return b.base.buf[:b.base.length:b.base.length]
}

func (b *CBB) Len() int {
	if b.child != nil {
		panic("unflushed child")
	}
	if b.isChild {
		return b.link.base.length - b.link.offset - int(b.link.pendingLenLen)
	}
	return b.base.length
}

func (b *CBB) addChild(outChild *CBB, lenLen uint8, isASN1 bool) bool {
	base := b.getBase()
	offset := base.length
	var prefixBytes []byte
	if !base.add(&prefixBytes, int(lenLen)) {
		return false
	}
	for i := range prefixBytes {
		prefixBytes[i] = 0
	}
	outChild.Zero()
	outChild.isChild = true
	outChild.link.base = base
	outChild.link.offset = offset
	outChild.link.pendingLenLen = lenLen
	outChild.link.pendingIsASN1 = isASN1
	b.child = outChild
	return true
}

func (b *CBB) addLengthPrefixed(outContents *CBB, lenLen uint8) bool {
	if !b.Flush() {
		return false
	}
	return b.addChild(outContents, lenLen, false)
}

func (b *CBB) AddU8LengthPrefixed(out *CBB) bool  { return b.addLengthPrefixed(out, 1) }
func (b *CBB) AddU16LengthPrefixed(out *CBB) bool { return b.addLengthPrefixed(out, 2) }
func (b *CBB) AddU24LengthPrefixed(out *CBB) bool { return b.addLengthPrefixed(out, 3) }

func (b *CBB) addBase128Integer(v uint64) bool {
	lenLen := 0
	for tmp := v; tmp > 0; tmp >>= 7 {
		lenLen++
	}
	if lenLen == 0 {
		lenLen = 1
	}
	for i := lenLen - 1; i >= 0; i-- {
		x := byte((v >> (7 * i)) & 0x7f)
		if i != 0 {
			x |= 0x80
		}
		if !b.AddU8(x) {
			return false
		}
	}
	return true
}

func (b *CBB) addDecimalASCII(v uint64) bool {
	var buf [21]byte
	return b.AddBytes(strconv.AppendUint(buf[:0], v, 10))
}

func (b *CBB) AddASN1(outContents *CBB, tag Tag) bool {
	if !b.Flush() {
		return false
	}
	tagBits := byte(tag>>TagShift) & 0xe0
	tagNumber := tag & TagNumberMask
	if tagNumber >= 0x1f {
		if !b.AddU8(tagBits|0x1f) || !b.addBase128Integer(uint64(tagNumber)) {
			return false
		}
	} else if !b.AddU8(tagBits | byte(tagNumber)) {
		return false
	}
	return b.addChild(outContents, 1, true)
}

func (b *CBB) AddBytes(data []byte) bool {
	var out []byte
	if !b.AddSpace(&out, len(data)) {
		return false
	}
	copy(out, data)
	return true
}

func (b *CBB) AddZeros(n int) bool {
	var out []byte
	if !b.AddSpace(&out, n) {
		return false
	}
	for i := range out {
		out[i] = 0
	}
	return true
}

func (b *CBB) AddSpace(outData *[]byte, n int) bool {
	if !b.Flush() || !b.getBase().add(outData, n) {
		return false
	}
	return true
}

func (b *CBB) Reserve(outData *[]byte, n int) bool {
	if !b.Flush() || !b.getBase().reserve(outData, n) {
		return false
	}
	return true
}

func (b *CBB) DidWrite(n int) bool {
	base := b.getBase()
	newLen := base.length + n
	if b.child != nil || newLen < base.length || newLen > len(base.buf) {
		return false
	}
	base.length = newLen
	return true
}

func (b *CBB) addU(v uint64, width int) bool {
	var buf []byte
	if !b.AddSpace(&buf, width) {
		return false
	}
	for i := width - 1; i >= 0; i-- {
		buf[i] = byte(v)
		v >>= 8
	}
	if v != 0 {
		b.onError()
		return false
	}
	return true
}

func (b *CBB) AddU8(v uint8) bool     { return b.addU(uint64(v), 1) }
func (b *CBB) AddU16(v uint16) bool   { return b.addU(uint64(v), 2) }
func (b *CBB) AddU16LE(v uint16) bool { return b.AddU16(bits.ReverseBytes16(v)) }
func (b *CBB) AddU24(v uint32) bool   { return b.addU(uint64(v), 3) }
func (b *CBB) AddU32(v uint32) bool   { return b.addU(uint64(v), 4) }
func (b *CBB) AddU32LE(v uint32) bool { return b.AddU32(bits.ReverseBytes32(v)) }
func (b *CBB) AddU48(v uint64) bool   { return b.addU(v, 6) }
func (b *CBB) AddU64(v uint64) bool   { return b.addU(v, 8) }
func (b *CBB) AddU64LE(v uint64) bool { return b.AddU64(bits.ReverseBytes64(v)) }

func (b *CBB) Discard(n int) {
	if b.child != nil {
		panic("CBB discard with a pending child")
	}
	if n < 0 || n > b.Len() {
		panic("invalid CBB discard length")
	}
	base := b.getBase()
	base.length -= n
}

func (b *CBB) DiscardChild() {
	if b.child == nil {
		return
	}
	base := b.getBase()
	base.length = b.child.link.offset
	b.child.link.base = nil
	b.child = nil
}

func (b *CBB) AddASN1Element(tag Tag, data []byte) bool {
	var child CBB
	if !b.AddASN1(&child, tag) || !child.AddBytes(data) || !b.Flush() {
		b.onError()
		return false
	}
	return true
}

func (b *CBB) AddASN1Uint64(value uint64) bool { return b.AddASN1Uint64WithTag(value, Integer) }

func (b *CBB) AddASN1Uint64WithTag(value uint64, tag Tag) bool {
	var child CBB
	started := false
	if !b.AddASN1(&child, tag) {
		goto err
	}
	for i := 0; i < 8; i++ {
		x := byte(value >> (8 * (7 - i)))
		if !started {
			if x == 0 {
				continue
			}
			if x&0x80 != 0 && !child.AddU8(0) {
				goto err
			}
			started = true
		}
		if !child.AddU8(x) {
			goto err
		}
	}
	if !started && !child.AddU8(0) {
		goto err
	}
	return b.Flush()

err:
	b.onError()
	return false
}

func (b *CBB) AddASN1Int64(value int64) bool { return b.AddASN1Int64WithTag(value, Integer) }

func (b *CBB) AddASN1Int64WithTag(value int64, tag Tag) bool {
	if value >= 0 {
		return b.AddASN1Uint64WithTag(uint64(value), tag)
	}
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], uint64(value))
	start := 7
	for start > 0 && buf[start] == 0xff && buf[start-1]&0x80 != 0 {
		start--
	}
	var child CBB
	if !b.AddASN1(&child, tag) {
		goto err
	}
	for i := start; i >= 0; i-- {
		if !child.AddU8(buf[i]) {
			goto err
		}
	}
	return b.Flush()

err:
	b.onError()
	return false
}

func (b *CBB) AddASN1OctetString(data []byte) bool { return b.AddASN1Element(OctetString, data) }

func (b *CBB) AddASN1Bool(value bool) bool {
	var child CBB
	var x byte
	if value {
		x = 0xff
	}
	if !b.AddASN1(&child, Boolean) || !child.AddU8(x) || !b.Flush() {
		b.onError()
		return false
	}
	return true
}

func parseDottedDecimal(c *CBS, out *uint64) bool {
	if !c.GetU64Decimal(out) {
		return false
	}
	var dot byte
	return !c.GetU8(&dot) || (dot == '.' && c.Len() > 0)
}

func (b *CBB) AddASN1OIDFromText(text string) bool {
	if !b.Flush() {
		return false
	}
	var c CBS
	c.Init([]byte(text))
	var a, v uint64
	if !parseDottedDecimal(&c, &a) || !parseDottedDecimal(&c, &v) {
		return false
	}
	if a > 2 || (a < 2 && v > 39) || v > math.MaxUint64-80 || !b.addBase128Integer(40*a+v) {
		return false
	}
	for c.Len() > 0 {
		if !parseDottedDecimal(&c, &a) || !b.addBase128Integer(a) {
			return false
		}
	}
	return true
}

func (b *CBB) AddASN1RelativeOIDFromText(text string) bool {
	if !b.Flush() {
		return false
	}
	if len(text) == 0 {
		return false
	}
	var c CBS
	c.Init([]byte(text))
	for c.Len() > 0 {
		var a uint64
		if !parseDottedDecimal(&c, &a) || !b.addBase128Integer(a) {
			return false
		}
	}
	return true
}

func (b *CBB) AddASN1RelativeOIDFromDERToText(data []byte) bool {
	var der CBS
	der.Init(data)
	var v uint64
	if !der.GetASN1OIDComponent(&v) || !b.addDecimalASCII(v) {
		return false
	}
	for der.Len() != 0 {
		if !der.GetASN1OIDComponent(&v) || !b.AddU8('.') || !b.addDecimalASCII(v) {
			return false
		}
	}
	return true
}

func (b *CBB) AddASN1OIDComponent(value uint64) bool {
	if !b.Flush() {
		return false
	}
	return b.addBase128Integer(value)
}

func (b *CBB) FlushASN1SetOf() bool {
	if !b.Flush() {
		return false
	}
	numChildren := 0
	var cbs CBS
	cbs.Init(b.AsSpan())
	for cbs.Len() != 0 {
		if !cbs.GetAnyASN1Element(nil, nil, nil) {
			return false
		}
		numChildren++
	}
	if numChildren < 2 {
		return true
	}
	data := bytes.Clone(b.AsSpan())
	children := make([]CBS, numChildren)
	cbs.Init(data)
	for i := 0; i < numChildren; i++ {
		if !cbs.GetAnyASN1Element(&children[i], nil, nil) {
			return false
		}
	}
	sort.Slice(children, func(i, j int) bool {
		a, b := children[i].Data(), children[j].Data()
		common := len(a)
		if len(b) < common {
			common = len(b)
		}
		cmp := bytes.Compare(a[:common], b[:common])
		if cmp != 0 {
			return cmp < 0
		}
		return len(a) < len(b)
	})
	out := b.Data()
	offset := 0
	for i := 0; i < numChildren; i++ {
		copy(out[offset:], children[i].Data())
		offset += children[i].Len()
	}
	return true
}

func (b *CBB) FinishArray(out *[]byte) bool {
	var ptr []byte
	if !b.Finish(&ptr) {
		return false
	}
	*out = ptr
	return true
}
