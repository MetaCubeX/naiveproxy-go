// Copyright (C) 1995-2026 Jean-loup Gailly, Mark Adler
// Modified for Go, see licenses/zlib.txt.
// Go translation of third_party/zlib/adler32.c in NaiveProxy v154.0.8037.49-5.

package zlib

const base = 65521
const nmax = 5552

func do1(adler, sum2 uint32, buf *[16]byte, i int) (uint32, uint32) {
	adler += uint32(buf[i])
	sum2 += adler
	return adler, sum2
}

func do2(adler, sum2 uint32, buf *[16]byte, i int) (uint32, uint32) {
	adler, sum2 = do1(adler, sum2, buf, i)
	return do1(adler, sum2, buf, i+1)
}

// Expand DO4 and DO8 here. A full nest of calls prevents the inner
// checksum loop from inlining in Go.
func do16(adler, sum2 uint32, buf *[16]byte) (uint32, uint32) {
	adler, sum2 = do2(adler, sum2, buf, 0)
	adler, sum2 = do2(adler, sum2, buf, 2)
	adler, sum2 = do2(adler, sum2, buf, 4)
	adler, sum2 = do2(adler, sum2, buf, 6)
	adler, sum2 = do2(adler, sum2, buf, 8)
	adler, sum2 = do2(adler, sum2, buf, 10)
	adler, sum2 = do2(adler, sum2, buf, 12)
	adler, sum2 = do2(adler, sum2, buf, 14)
	return adler, sum2
}

// Use adler32_z's portable path on every Go host. The optional NEON
// and SSSE3 entry points require architecture-specific vector operations.
func adler32Z(adler uint32, buf []byte) uint32 {
	sum2 := adler >> 16
	adler &= 0xffff
	if len(buf) == 1 {
		adler += uint32(buf[0])
		if adler >= base {
			adler -= base
		}
		sum2 += adler
		if sum2 >= base {
			sum2 -= base
		}
		return adler | (sum2 << 16)
	}
	if buf == nil {
		return 1
	}
	if len(buf) < 16 {
		for _, v := range buf {
			adler += uint32(v)
			sum2 += adler
		}
		if adler >= base {
			adler -= base
		}
		sum2 %= base
		return adler | (sum2 << 16)
	}
	for len(buf) >= nmax {
		for n := nmax / 16; n > 0; n-- {
			adler, sum2 = do16(adler, sum2, (*[16]byte)(buf))
			buf = buf[16:]
		}
		adler %= base
		sum2 %= base
	}
	if len(buf) != 0 {
		for len(buf) >= 16 {
			adler, sum2 = do16(adler, sum2, (*[16]byte)(buf))
			buf = buf[16:]
		}
		for _, v := range buf {
			adler += uint32(v)
			sum2 += adler
		}
		adler %= base
		sum2 %= base
	}
	return adler | (sum2 << 16)
}

func adler32(adler uint32, buf []byte) uint32 {
	return adler32Z(adler, buf)
}
