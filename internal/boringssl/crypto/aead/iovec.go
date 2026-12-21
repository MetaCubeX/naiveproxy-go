// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/cipher/internal.h in NaiveProxy v154.0.8037.49-5.

package aead

import "math"

// ioVec is a CRYPTO_IOVEC. Both slices have the same length.
type ioVec struct {
	out, in []byte
}

// SealScatter supplies adjacent output slices for the two input vectors.
// Go AES-GCM requires a single input slice, as does a split final block.
func (v ioVec) contiguous(extra ioVec) ioVec {
	if len(extra.in) == 0 {
		return v
	}
	copy(v.out, v.in)
	copy(extra.out, extra.in)
	out := v.out[:len(v.out)+len(extra.out)]
	return ioVec{in: out, out: out}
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

// ForEachBlockRange<WriteOut=true>. The client uses 64-byte ChaCha20
// blocks and the 16-byte AES case of ForEachBlockRange_Dynamic.
func forEachBlockRange(blockSize int, vecs []ioVec, whole, final func(in, out []byte) bool) bool {
	removePrefix := func(v *ioVec, n int) {
		v.in = v.in[n:]
		v.out = v.out[n:]
	}

	trimmed := vecs
	for len(trimmed) != 0 && len(trimmed[len(trimmed)-1].in) == 0 {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) == 0 {
		return final(nil, nil)
	}
	currentRangeHead, currentRangeRest := trimmed[0], trimmed[1:]
	for len(currentRangeRest) != 0 {
		wholeBlocksLen := len(currentRangeHead.in) / blockSize * blockSize
		if wholeBlocksLen != 0 {
			if !whole(currentRangeHead.in[:wholeBlocksLen], currentRangeHead.out[:wholeBlocksLen]) {
				return false
			}
			removePrefix(&currentRangeHead, wholeBlocksLen)
		}
		if len(currentRangeHead.in) == 0 {
			currentRangeHead, currentRangeRest = currentRangeRest[0], currentRangeRest[1:]
			continue
		}

		// For adjacent outputs the final split block can be assembled
		// in place instead of allocating scratch space for the callbacks.
		if len(currentRangeRest) == 1 {
			n := len(currentRangeHead.out)
			end := n + len(currentRangeRest[0].out)
			if end <= blockSize && end <= cap(currentRangeHead.out) &&
				&currentRangeHead.out[:end][n] == &currentRangeRest[0].out[0] {
				v := currentRangeHead.contiguous(currentRangeRest[0])
				return final(v.in, v.out)
			}
		}

		var buf [2][64]byte
		in, out := buf[0][:blockSize], buf[1][:blockSize]
		collectFromHead, collectFromRest := currentRangeHead, currentRangeRest
		used := 0
		for {
			remaining := blockSize - used
			if remaining < len(collectFromHead.in) {
				copy(in[used:], collectFromHead.in[:remaining])
				removePrefix(&collectFromHead, remaining)
				break
			}
			used += copy(in[used:], collectFromHead.in)
			if len(collectFromRest) == 0 {
				if !final(in[:used], out[:used]) {
					return false
				}
				copySpanToIOVec(out[:used], currentRangeHead, currentRangeRest)
				return true
			}
			collectFromHead, collectFromRest = collectFromRest[0], collectFromRest[1:]
		}
		if !whole(in, out) {
			return false
		}
		copySpanToIOVec(out, currentRangeHead, currentRangeRest)
		currentRangeHead, currentRangeRest = collectFromHead, collectFromRest
	}
	return final(currentRangeHead.in, currentRangeHead.out)
}
