// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/poly1305/poly1305.cc in NaiveProxy v154.0.8037.49-5.

package chacha

import "encoding/binary"

// The 26-bit portable path from Andrew Moon's public-domain poly1305-donna.
type poly1305State struct {
	r0, r1, r2, r3, r4 uint32
	s1, s2, s3, s4     uint32
	h0, h1, h2, h3, h4 uint32
	buf                [16]byte
	bufUsed            int
	key                [16]byte
}

func mul32x32(a, b uint32) uint64 { return uint64(a) * uint64(b) }

func (s *poly1305State) updateBlocks(in []byte) {
	var t0, t1, t2, t3 uint32
	var t [5]uint64
	var b uint32
	var c uint64
	var mp [16]byte
	if len(in) < 16 {
		goto poly1305DonnaAtMost15Bytes
	}
poly1305Donna16Bytes:
	t0 = binary.LittleEndian.Uint32(in[0:])
	t1 = binary.LittleEndian.Uint32(in[4:])
	t2 = binary.LittleEndian.Uint32(in[8:])
	t3 = binary.LittleEndian.Uint32(in[12:])
	in = in[16:]
	s.h0 += t0 & 0x3ffffff
	s.h1 += uint32(((uint64(t1)<<32 | uint64(t0)) >> 26) & 0x3ffffff)
	s.h2 += uint32(((uint64(t2)<<32 | uint64(t1)) >> 20) & 0x3ffffff)
	s.h3 += uint32(((uint64(t3)<<32 | uint64(t2)) >> 14) & 0x3ffffff)
	s.h4 += t3>>8 | (1 << 24)
poly1305DonnaMul:
	t[0] = mul32x32(s.h0, s.r0) + mul32x32(s.h1, s.s4) + mul32x32(s.h2, s.s3) + mul32x32(s.h3, s.s2) + mul32x32(s.h4, s.s1)
	t[1] = mul32x32(s.h0, s.r1) + mul32x32(s.h1, s.r0) + mul32x32(s.h2, s.s4) + mul32x32(s.h3, s.s3) + mul32x32(s.h4, s.s2)
	t[2] = mul32x32(s.h0, s.r2) + mul32x32(s.h1, s.r1) + mul32x32(s.h2, s.r0) + mul32x32(s.h3, s.s4) + mul32x32(s.h4, s.s3)
	t[3] = mul32x32(s.h0, s.r3) + mul32x32(s.h1, s.r2) + mul32x32(s.h2, s.r1) + mul32x32(s.h3, s.r0) + mul32x32(s.h4, s.s4)
	t[4] = mul32x32(s.h0, s.r4) + mul32x32(s.h1, s.r3) + mul32x32(s.h2, s.r2) + mul32x32(s.h3, s.r1) + mul32x32(s.h4, s.r0)

	s.h0 = uint32(t[0]) & 0x3ffffff
	c = t[0] >> 26
	t[1] += c
	s.h1 = uint32(t[1]) & 0x3ffffff
	b = uint32(t[1] >> 26)
	t[2] += uint64(b)
	s.h2 = uint32(t[2]) & 0x3ffffff
	b = uint32(t[2] >> 26)
	t[3] += uint64(b)
	s.h3 = uint32(t[3]) & 0x3ffffff
	b = uint32(t[3] >> 26)
	t[4] += uint64(b)
	s.h4 = uint32(t[4]) & 0x3ffffff
	b = uint32(t[4] >> 26)
	s.h0 += b * 5
	if len(in) >= 16 {
		goto poly1305Donna16Bytes
	}
poly1305DonnaAtMost15Bytes:
	if len(in) == 0 {
		return
	}
	copy(mp[:], in)
	mp[len(in)] = 1
	in = nil
	t0 = binary.LittleEndian.Uint32(mp[0:])
	t1 = binary.LittleEndian.Uint32(mp[4:])
	t2 = binary.LittleEndian.Uint32(mp[8:])
	t3 = binary.LittleEndian.Uint32(mp[12:])
	s.h0 += t0 & 0x3ffffff
	s.h1 += uint32(((uint64(t1)<<32 | uint64(t0)) >> 26) & 0x3ffffff)
	s.h2 += uint32(((uint64(t2)<<32 | uint64(t1)) >> 20) & 0x3ffffff)
	s.h3 += uint32(((uint64(t3)<<32 | uint64(t2)) >> 14) & 0x3ffffff)
	s.h4 += t3 >> 8
	goto poly1305DonnaMul
}

func (s *poly1305State) init(key *[32]byte) {
	t0 := binary.LittleEndian.Uint32(key[:])
	t1 := binary.LittleEndian.Uint32(key[4:])
	t2 := binary.LittleEndian.Uint32(key[8:])
	t3 := binary.LittleEndian.Uint32(key[12:])
	s.r0 = t0 & 0x3ffffff
	t0 >>= 26
	t0 |= t1 << 6
	s.r1 = t0 & 0x3ffff03
	t1 >>= 20
	t1 |= t2 << 12
	s.r2 = t1 & 0x3ffc0ff
	t2 >>= 14
	t2 |= t3 << 18
	s.r3 = t2 & 0x3f03fff
	t3 >>= 8
	s.r4 = t3 & 0x00fffff
	s.s1 = s.r1 * 5
	s.s2 = s.r2 * 5
	s.s3 = s.r3 * 5
	s.s4 = s.r4 * 5
	s.h0, s.h1, s.h2, s.h3, s.h4 = 0, 0, 0, 0, 0
	s.bufUsed = 0
	copy(s.key[:], key[16:])
}

func (s *poly1305State) update(in []byte) {
	if len(in) == 0 {
		return
	}
	if s.bufUsed != 0 {
		todo := 16 - s.bufUsed
		if todo > len(in) {
			todo = len(in)
		}
		copy(s.buf[s.bufUsed:], in[:todo])
		s.bufUsed += todo
		in = in[todo:]
		if s.bufUsed == 16 {
			s.updateBlocks(s.buf[:])
			s.bufUsed = 0
		}
	}
	if len(in) >= 16 {
		todo := len(in) &^ 15
		s.updateBlocks(in[:todo])
		in = in[todo:]
	}
	if len(in) > 0 {
		s.bufUsed = copy(s.buf[:], in)
	}
}

func (s *poly1305State) finish(mac *[16]byte) {
	if s.bufUsed != 0 {
		s.updateBlocks(s.buf[:s.bufUsed])
	}
	b := s.h0 >> 26
	s.h0 &= 0x3ffffff
	s.h1 += b
	b = s.h1 >> 26
	s.h1 &= 0x3ffffff
	s.h2 += b
	b = s.h2 >> 26
	s.h2 &= 0x3ffffff
	s.h3 += b
	b = s.h3 >> 26
	s.h3 &= 0x3ffffff
	s.h4 += b
	b = s.h4 >> 26
	s.h4 &= 0x3ffffff
	s.h0 += b * 5
	g0 := s.h0 + 5
	b = g0 >> 26
	g0 &= 0x3ffffff
	g1 := s.h1 + b
	b = g1 >> 26
	g1 &= 0x3ffffff
	g2 := s.h2 + b
	b = g2 >> 26
	g2 &= 0x3ffffff
	g3 := s.h3 + b
	b = g3 >> 26
	g3 &= 0x3ffffff
	g4 := s.h4 + b - (1 << 26)
	b = (g4 >> 31) - 1
	nb := ^b
	s.h0 = s.h0&nb | g0&b
	s.h1 = s.h1&nb | g1&b
	s.h2 = s.h2&nb | g2&b
	s.h3 = s.h3&nb | g3&b
	s.h4 = s.h4&nb | g4&b
	f0 := uint64(s.h0|s.h1<<26) + uint64(binary.LittleEndian.Uint32(s.key[:]))
	f1 := uint64(s.h1>>6|s.h2<<20) + uint64(binary.LittleEndian.Uint32(s.key[4:]))
	f2 := uint64(s.h2>>12|s.h3<<14) + uint64(binary.LittleEndian.Uint32(s.key[8:]))
	f3 := uint64(s.h3>>18|s.h4<<8) + uint64(binary.LittleEndian.Uint32(s.key[12:]))
	binary.LittleEndian.PutUint32(mac[:], uint32(f0))
	f1 += f0 >> 32
	binary.LittleEndian.PutUint32(mac[4:], uint32(f1))
	f2 += f1 >> 32
	binary.LittleEndian.PutUint32(mac[8:], uint32(f2))
	f3 += f2 >> 32
	binary.LittleEndian.PutUint32(mac[12:], uint32(f3))
}
