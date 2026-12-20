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
	a, b, c, d, e := s.h[0], s.h[1], s.h[2], s.h[3], s.h[4]
	var x [16]uint32
	for i := 0; i < 80; i++ {
		if i < 16 {
			x[i] = binary.BigEndian.Uint32(block[4*i:])
		} else {
			x[i&15] = bits.RotateLeft32(x[i&15]^x[(i+2)&15]^x[(i+8)&15]^x[(i+13)&15], 1)
		}
		t := x[i&15]
		switch {
		case i < 20:
			t += e + 0x5a827999 + bits.RotateLeft32(a, 5) + (((c ^ d) & b) ^ d)
		case i < 40:
			t += e + 0x6ed9eba1 + bits.RotateLeft32(a, 5) + (b ^ c ^ d)
		case i < 60:
			t += e + 0x8f1bbcdc + bits.RotateLeft32(a, 5) + ((b & c) | ((b | c) & d))
		default:
			t += e + 0xca62c1d6 + bits.RotateLeft32(a, 5) + (b ^ c ^ d)
		}
		a, b, c, d, e = t, a, bits.RotateLeft32(b, 30), c, d
	}
	s.h[0] += a
	s.h[1] += b
	s.h[2] += c
	s.h[3] += d
	s.h[4] += e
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
