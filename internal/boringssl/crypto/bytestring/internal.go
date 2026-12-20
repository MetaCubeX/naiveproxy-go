// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/bytestring/internal.h.

package bytestring

func (b *CBB) AsSpan() []byte { return b.Data() }

// D2IFromCBS preserves the input pointer and previous output on failure.
func D2IFromCBS[T any](out **T, inp *[]byte, n int, parse func(*CBS) *T) *T {
	if n < 0 || n > len(*inp) {
		return nil
	}
	var c CBS
	c.Init((*inp)[:n])
	ret := parse(&c)
	if ret == nil {
		return nil
	}
	if out != nil {
		*out = ret
	}
	*inp = (*inp)[n-c.Len():]
	return ret
}

func I2DFromCBB(capacity int, outp *[]byte, encode func(*CBB) bool) int {
	var b CBB
	defer b.Cleanup()
	if !b.Init(capacity) || !encode(&b) {
		return -1
	}
	return b.FinishI2D(outp)
}
