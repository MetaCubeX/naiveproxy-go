// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/sha/sha1.cc.inc and crypto/fipsmodule/digest/md32_common.h in NaiveProxy v154.0.8037.49-5.

package tlscbc

import (
	"encoding/binary"
	"math/bits"
)

// Only the inner SHA-1 of a TLS 1.2 CBC record needs access to the chaining
// words. The final blocks contain a secret-length suffix (tls_cbc.cc).
type sha1Context struct {
	h      [5]uint32
	nl, nh uint32
	data   [64]byte
	num    int
}

func (s *sha1Context) init() {
	*s = sha1Context{h: [5]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0}}
}

func (s *sha1Context) transform(block []byte) {
	sha1BlockDataOrder(&s.h, block, 1)
}

func (s *sha1Context) update(in []byte) { s.md32Update(in) }

func (s *sha1Context) outputState(out *[20]byte) {
	binary.BigEndian.PutUint32(out[:], s.h[0])
	binary.BigEndian.PutUint32(out[4:], s.h[1])
	binary.BigEndian.PutUint32(out[8:], s.h[2])
	binary.BigEndian.PutUint32(out[12:], s.h[3])
	binary.BigEndian.PutUint32(out[16:], s.h[4])
}

func (s *sha1Context) final(out *[20]byte) {
	s.md32Final()
	s.outputState(out)
}

const (
	k00_19 = 0x5a827999
	k20_39 = 0x6ed9eba1
	k40_59 = 0x8f1bbcdc
	k60_79 = 0xca62c1d6
)

func xUpdate(xa, xb, xc, xd uint32) uint32 {
	return bits.RotateLeft32(xa^xb^xc^xd, 1)
}

// Each BODY macro assigns f, rotates b and, starting at round 16, updates
// the schedule word xi. Return those words in assignment order.
func body00_15(a, b, c, d, e, xi uint32) (uint32, uint32) {
	f := xi + e + k00_19 + bits.RotateLeft32(a, 5) + (((c ^ d) & b) ^ d)
	return f, bits.RotateLeft32(b, 30)
}

func body16_19(a, b, c, d, e, xa, xb, xc, xd uint32) (uint32, uint32, uint32) {
	xi := xUpdate(xa, xb, xc, xd)
	f := xi + e + k00_19 + bits.RotateLeft32(a, 5) + (((c ^ d) & b) ^ d)
	return f, bits.RotateLeft32(b, 30), xi
}

// BODY_20_31 names xi separately. BODY_32_39 uses xa for both the
// input and the output. Both return the schedule word to the same slot.
func body20_39(a, b, c, d, e, xa, xb, xc, xd uint32) (uint32, uint32, uint32) {
	xi := xUpdate(xa, xb, xc, xd)
	f := xi + e + k20_39 + bits.RotateLeft32(a, 5) + (b ^ c ^ d)
	return f, bits.RotateLeft32(b, 30), xi
}

func body40_59(a, b, c, d, e, xa, xb, xc, xd uint32) (uint32, uint32, uint32) {
	xi := xUpdate(xa, xb, xc, xd)
	f := xi + e + k40_59 + bits.RotateLeft32(a, 5) + ((b & c) | ((b | c) & d))
	return f, bits.RotateLeft32(b, 30), xi
}

func body60_79(a, b, c, d, e, xa, xb, xc, xd uint32) (uint32, uint32, uint32) {
	xi := xUpdate(xa, xb, xc, xd)
	f := xi + e + k60_79 + bits.RotateLeft32(a, 5) + (b ^ c ^ d)
	return f, bits.RotateLeft32(b, 30), xi
}

// sha1_block_data_order_nohw takes at least one block. X(i) is x[i].
// Successive calls rotate the working words through argument positions.
func sha1BlockDataOrder(state *[5]uint32, data []byte, num int) {
	var a, b, c, d, e, t uint32
	var x [16]uint32

	a = state[0]
	b = state[1]
	c = state[2]
	d = state[3]
	e = state[4]

	for {
		x[0] = binary.BigEndian.Uint32(data)
		data = data[4:]
		x[1] = binary.BigEndian.Uint32(data)
		data = data[4:]
		t, b = body00_15(a, b, c, d, e, x[0])
		x[2] = binary.BigEndian.Uint32(data)
		data = data[4:]
		e, a = body00_15(t, a, b, c, d, x[1])
		x[3] = binary.BigEndian.Uint32(data)
		data = data[4:]
		d, t = body00_15(e, t, a, b, c, x[2])
		x[4] = binary.BigEndian.Uint32(data)
		data = data[4:]
		c, e = body00_15(d, e, t, a, b, x[3])
		x[5] = binary.BigEndian.Uint32(data)
		data = data[4:]
		b, d = body00_15(c, d, e, t, a, x[4])
		x[6] = binary.BigEndian.Uint32(data)
		data = data[4:]
		a, c = body00_15(b, c, d, e, t, x[5])
		x[7] = binary.BigEndian.Uint32(data)
		data = data[4:]
		t, b = body00_15(a, b, c, d, e, x[6])
		x[8] = binary.BigEndian.Uint32(data)
		data = data[4:]
		e, a = body00_15(t, a, b, c, d, x[7])
		x[9] = binary.BigEndian.Uint32(data)
		data = data[4:]
		d, t = body00_15(e, t, a, b, c, x[8])
		x[10] = binary.BigEndian.Uint32(data)
		data = data[4:]
		c, e = body00_15(d, e, t, a, b, x[9])
		x[11] = binary.BigEndian.Uint32(data)
		data = data[4:]
		b, d = body00_15(c, d, e, t, a, x[10])
		x[12] = binary.BigEndian.Uint32(data)
		data = data[4:]
		a, c = body00_15(b, c, d, e, t, x[11])
		x[13] = binary.BigEndian.Uint32(data)
		data = data[4:]
		t, b = body00_15(a, b, c, d, e, x[12])
		x[14] = binary.BigEndian.Uint32(data)
		data = data[4:]
		e, a = body00_15(t, a, b, c, d, x[13])
		x[15] = binary.BigEndian.Uint32(data)
		data = data[4:]
		d, t = body00_15(e, t, a, b, c, x[14])
		c, e = body00_15(d, e, t, a, b, x[15])

		b, d, x[0] = body16_19(c, d, e, t, a, x[0], x[2], x[8], x[13])
		a, c, x[1] = body16_19(b, c, d, e, t, x[1], x[3], x[9], x[14])
		t, b, x[2] = body16_19(a, b, c, d, e, x[2], x[4], x[10], x[15])
		e, a, x[3] = body16_19(t, a, b, c, d, x[3], x[5], x[11], x[0])

		d, t, x[4] = body20_39(e, t, a, b, c, x[4], x[6], x[12], x[1])
		c, e, x[5] = body20_39(d, e, t, a, b, x[5], x[7], x[13], x[2])
		b, d, x[6] = body20_39(c, d, e, t, a, x[6], x[8], x[14], x[3])
		a, c, x[7] = body20_39(b, c, d, e, t, x[7], x[9], x[15], x[4])
		t, b, x[8] = body20_39(a, b, c, d, e, x[8], x[10], x[0], x[5])
		e, a, x[9] = body20_39(t, a, b, c, d, x[9], x[11], x[1], x[6])
		d, t, x[10] = body20_39(e, t, a, b, c, x[10], x[12], x[2], x[7])
		c, e, x[11] = body20_39(d, e, t, a, b, x[11], x[13], x[3], x[8])
		b, d, x[12] = body20_39(c, d, e, t, a, x[12], x[14], x[4], x[9])
		a, c, x[13] = body20_39(b, c, d, e, t, x[13], x[15], x[5], x[10])
		t, b, x[14] = body20_39(a, b, c, d, e, x[14], x[0], x[6], x[11])
		e, a, x[15] = body20_39(t, a, b, c, d, x[15], x[1], x[7], x[12])

		d, t, x[0] = body20_39(e, t, a, b, c, x[0], x[2], x[8], x[13])
		c, e, x[1] = body20_39(d, e, t, a, b, x[1], x[3], x[9], x[14])
		b, d, x[2] = body20_39(c, d, e, t, a, x[2], x[4], x[10], x[15])
		a, c, x[3] = body20_39(b, c, d, e, t, x[3], x[5], x[11], x[0])
		t, b, x[4] = body20_39(a, b, c, d, e, x[4], x[6], x[12], x[1])
		e, a, x[5] = body20_39(t, a, b, c, d, x[5], x[7], x[13], x[2])
		d, t, x[6] = body20_39(e, t, a, b, c, x[6], x[8], x[14], x[3])
		c, e, x[7] = body20_39(d, e, t, a, b, x[7], x[9], x[15], x[4])

		b, d, x[8] = body40_59(c, d, e, t, a, x[8], x[10], x[0], x[5])
		a, c, x[9] = body40_59(b, c, d, e, t, x[9], x[11], x[1], x[6])
		t, b, x[10] = body40_59(a, b, c, d, e, x[10], x[12], x[2], x[7])
		e, a, x[11] = body40_59(t, a, b, c, d, x[11], x[13], x[3], x[8])
		d, t, x[12] = body40_59(e, t, a, b, c, x[12], x[14], x[4], x[9])
		c, e, x[13] = body40_59(d, e, t, a, b, x[13], x[15], x[5], x[10])
		b, d, x[14] = body40_59(c, d, e, t, a, x[14], x[0], x[6], x[11])
		a, c, x[15] = body40_59(b, c, d, e, t, x[15], x[1], x[7], x[12])
		t, b, x[0] = body40_59(a, b, c, d, e, x[0], x[2], x[8], x[13])
		e, a, x[1] = body40_59(t, a, b, c, d, x[1], x[3], x[9], x[14])
		d, t, x[2] = body40_59(e, t, a, b, c, x[2], x[4], x[10], x[15])
		c, e, x[3] = body40_59(d, e, t, a, b, x[3], x[5], x[11], x[0])
		b, d, x[4] = body40_59(c, d, e, t, a, x[4], x[6], x[12], x[1])
		a, c, x[5] = body40_59(b, c, d, e, t, x[5], x[7], x[13], x[2])
		t, b, x[6] = body40_59(a, b, c, d, e, x[6], x[8], x[14], x[3])
		e, a, x[7] = body40_59(t, a, b, c, d, x[7], x[9], x[15], x[4])
		d, t, x[8] = body40_59(e, t, a, b, c, x[8], x[10], x[0], x[5])
		c, e, x[9] = body40_59(d, e, t, a, b, x[9], x[11], x[1], x[6])
		b, d, x[10] = body40_59(c, d, e, t, a, x[10], x[12], x[2], x[7])
		a, c, x[11] = body40_59(b, c, d, e, t, x[11], x[13], x[3], x[8])

		t, b, x[12] = body60_79(a, b, c, d, e, x[12], x[14], x[4], x[9])
		e, a, x[13] = body60_79(t, a, b, c, d, x[13], x[15], x[5], x[10])
		d, t, x[14] = body60_79(e, t, a, b, c, x[14], x[0], x[6], x[11])
		c, e, x[15] = body60_79(d, e, t, a, b, x[15], x[1], x[7], x[12])
		b, d, x[0] = body60_79(c, d, e, t, a, x[0], x[2], x[8], x[13])
		a, c, x[1] = body60_79(b, c, d, e, t, x[1], x[3], x[9], x[14])
		t, b, x[2] = body60_79(a, b, c, d, e, x[2], x[4], x[10], x[15])
		e, a, x[3] = body60_79(t, a, b, c, d, x[3], x[5], x[11], x[0])
		d, t, x[4] = body60_79(e, t, a, b, c, x[4], x[6], x[12], x[1])
		c, e, x[5] = body60_79(d, e, t, a, b, x[5], x[7], x[13], x[2])
		b, d, x[6] = body60_79(c, d, e, t, a, x[6], x[8], x[14], x[3])
		a, c, x[7] = body60_79(b, c, d, e, t, x[7], x[9], x[15], x[4])
		t, b, x[8] = body60_79(a, b, c, d, e, x[8], x[10], x[0], x[5])
		e, a, x[9] = body60_79(t, a, b, c, d, x[9], x[11], x[1], x[6])
		d, t, x[10] = body60_79(e, t, a, b, c, x[10], x[12], x[2], x[7])
		c, e, x[11] = body60_79(d, e, t, a, b, x[11], x[13], x[3], x[8])
		b, d, x[12] = body60_79(c, d, e, t, a, x[12], x[14], x[4], x[9])
		a, c, x[13] = body60_79(b, c, d, e, t, x[13], x[15], x[5], x[10])
		t, b, x[14] = body60_79(a, b, c, d, e, x[14], x[0], x[6], x[11])
		e, a, x[15] = body60_79(t, a, b, c, d, x[15], x[1], x[7], x[12])

		state[0] += e
		state[1] += t
		state[2] += a
		state[3] += b
		state[4] += c
		num--
		if num == 0 {
			break
		}

		a = state[0]
		b = state[1]
		c = state[2]
		d = state[3]
		e = state[4]
	}
}
