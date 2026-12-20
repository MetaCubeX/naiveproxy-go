// Copyright 1999-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/digest/md32_common.h in NaiveProxy v154.0.8037.49-5.

package tlscbc

import "encoding/binary"

// The only Traits instantiation needed for the TLS CBC record is SHA1Traits.
func (s *sha1Context) md32Update(in []byte) {
	const blockSize = 64
	if len(in) == 0 {
		return
	}
	l := s.nl + (uint32(len(in)) << 3)
	if l < s.nl {
		s.nh++
	}
	s.nh += uint32(len(in) >> 29)
	s.nl = l
	n := s.num
	if n != 0 {
		if len(in) >= blockSize || len(in)+n >= blockSize {
			copy(s.data[n:], in[:blockSize-n])
			s.transform(s.data[:])
			in = in[blockSize-n:]
			s.num = 0
			s.data = [blockSize]byte{}
		} else {
			copy(s.data[n:], in)
			s.num += len(in)
			return
		}
	}
	n = len(in) / blockSize
	if n > 0 {
		for i := 0; i < n; i++ {
			s.transform(in[i*blockSize:])
		}
		in = in[n*blockSize:]
	}
	if len(in) != 0 {
		s.num = len(in)
		copy(s.data[:], in)
	}
}

func (s *sha1Context) md32Final() {
	const blockSize = 64
	n := s.num
	s.data[n] = 0x80
	n++
	if n > blockSize-8 {
		for i := n; i < blockSize; i++ {
			s.data[i] = 0
		}
		n = 0
		s.transform(s.data[:])
	}
	for i := n; i < blockSize-8; i++ {
		s.data[i] = 0
	}
	binary.BigEndian.PutUint32(s.data[blockSize-8:], s.nh)
	binary.BigEndian.PutUint32(s.data[blockSize-4:], s.nl)
	s.transform(s.data[:])
	s.num = 0
	s.data = [blockSize]byte{}
}
