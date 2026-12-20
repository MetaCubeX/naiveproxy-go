// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/cipher/internal.h in NaiveProxy v154.0.8037.49-5.

package chacha

import "math"

// ioVec is a CRYPTO_IOVEC. Both slices have the same length.
type ioVec struct {
	out, in []byte
}

func isValid(vecs []ioVec) bool {
	allowed := math.MaxInt
	for _, v := range vecs {
		if len(v.in) != len(v.out) || len(v.in) > allowed {
			return false
		}
		allowed -= len(v.in)
	}
	return true
}

func totalLength(vecs []ioVec) int {
	total := 0
	for _, v := range vecs {
		total += len(v.in)
	}
	return total
}

func copySpanToIOVec(out []byte, head ioVec, rest []ioVec) {
	for {
		n := copy(head.out, out)
		out = out[n:]
		if len(out) == 0 {
			break
		}
		head = rest[0]
		rest = rest[1:]
	}
}

func (v *ioVec) removePrefix(n int) {
	v.in = v.in[n:]
	v.out = v.out[n:]
}

// ForEachBlockRange<64, WriteOut=true> with the ChaCha20-Poly1305
// callbacks. Both callbacks always succeed. Calling them directly keeps
// the two temporary blocks on the stack.
func (b *blockRange) forEachBlockRange(vecs []ioVec) {
	const blockSize = 64
	for len(vecs) != 0 && len(vecs[len(vecs)-1].in) == 0 {
		vecs = vecs[:len(vecs)-1]
	}
	if len(vecs) == 0 {
		b.run(nil, nil, true)
		return
	}
	head, rest := vecs[0], vecs[1:]
	for len(rest) != 0 {
		n := len(head.in) / blockSize * blockSize
		if n != 0 {
			b.run(head.in[:n], head.out[:n], false)
			head.removePrefix(n)
		}
		if len(head.in) == 0 {
			head, rest = rest[0], rest[1:]
			continue
		}

		var in, out [blockSize]byte
		from, tail := head, rest
		used := 0
		for {
			remaining := blockSize - used
			if remaining < len(from.in) {
				copy(in[used:], from.in[:remaining])
				from.removePrefix(remaining)
				break
			}
			used += copy(in[used:], from.in)
			if len(tail) == 0 {
				b.run(in[:used], out[:used], true)
				copySpanToIOVec(out[:used], head, rest)
				return
			}
			from, tail = tail[0], tail[1:]
		}
		b.run(in[:], out[:], false)
		copySpanToIOVec(out[:], head, rest)
		head, rest = from, tail
	}
	b.run(head.in, head.out, true)
}
