// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/mlkem/mlkem.cc.inc in NaiveProxy v154.0.8037.49-5.

package mlkem

func scalarEncode10(out []byte, s *scalar) {
	for i := 0; i < degree; i += 4 {
		s0, s1, s2, s3 := s[i], s[i+1], s[i+2], s[i+3]
		out[0] = byte(s0)
		out[1] = byte(s0>>8 | s1<<2)
		out[2] = byte(s1>>6 | s2<<4)
		out[3] = byte(s2>>4 | s3<<6)
		out[4] = byte(s3 >> 2)
		out = out[5:]
	}
}

func scalarEncode12(out []byte, s *scalar) {
	for i := 0; i < degree; i += 2 {
		s0, s1 := s[i], s[i+1]
		out[0] = byte(s0)
		out[1] = byte(s0>>8 | s1<<4)
		out[2] = byte(s1 >> 4)
		out = out[3:]
	}
}

func scalarEncode4(out []byte, s *scalar) {
	for i := 0; i < degree; i += 2 {
		out[0] = byte(s[i] | s[i+1]<<4)
		out = out[1:]
	}
}

func scalarEncode1(out []byte, s *scalar) {
	for i := 0; i < degree; i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b |= byte(s[i+j] << j)
		}
		out[i/8] = b
	}
}

func vectorEncode(out []byte, v *vector, bits int) {
	for i := range v {
		dst := out[i*bits*degree/8:]
		switch bits {
		case 10:
			scalarEncode10(dst, &v[i])
		case 12:
			scalarEncode12(dst, &v[i])
		default:
			panic("invalid vector encoding width")
		}
	}
}

func scalarDecode10(out *scalar, in []byte) {
	for i := 0; i < degree; i += 4 {
		out[i] = uint16(in[0]) | uint16(in[1]&3)<<8
		out[i+1] = uint16(in[1]>>2) | uint16(in[2]&15)<<6
		out[i+2] = uint16(in[2]>>4) | uint16(in[3]&63)<<4
		out[i+3] = uint16(in[3]>>6) | uint16(in[4])<<2
		in = in[5:]
	}
}

func scalarDecode4(out *scalar, in []byte) {
	for i := 0; i < degree; i += 2 {
		out[i] = uint16(in[0] & 15)
		out[i+1] = uint16(in[0] >> 4)
		in = in[1:]
	}
}

func scalarDecode1(out *scalar, in []byte) {
	for i := 0; i < degree; i += 8 {
		b := in[i/8]
		for j := 0; j < 8; j++ {
			out[i+j] = uint16(b>>j) & 1
		}
	}
}

func vectorDecode10(out *vector, in []byte) {
	for i := range out {
		scalarDecode10(&out[i], in[i*10*degree/8:])
	}
}

func compress(x uint16, bits int) uint16 {
	shifted := uint32(x) << bits
	product := uint64(shifted) * kBarrettMultiplier
	quotient := uint32(product >> kBarrettShift)
	remainder := shifted - quotient*kPrime
	// Bounded by 2*kPrime, so the top bit is the constant-time less-than flag.
	quotient += (kHalfPrime - remainder) >> 31
	quotient += (kPrime + kHalfPrime - remainder) >> 31
	return uint16(quotient & ((1 << bits) - 1))
}

func decompress(x uint16, bits int) uint16 {
	product := uint32(x) * kPrime
	power := uint32(1) << bits
	remainder := product & (power - 1)
	lower := product >> bits
	return uint16(lower + (remainder >> (bits - 1)))
}

func scalarCompress(s *scalar, bits int) {
	for i := range s {
		s[i] = compress(s[i], bits)
	}
}

func scalarDecompress(s *scalar, bits int) {
	for i := range s {
		s[i] = decompress(s[i], bits)
	}
}

func vectorCompress(v *vector, bits int) {
	for i := range v {
		scalarCompress(&v[i], bits)
	}
}

func vectorDecompress(v *vector, bits int) {
	for i := range v {
		scalarDecompress(&v[i], bits)
	}
}
