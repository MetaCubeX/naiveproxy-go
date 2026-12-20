// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/hkdf/hkdf.cc.inc in NaiveProxy v154.0.8037.49-5.

// Package hkdf derives TLS key material with HKDF and the TLS 1.2 PRF.
package hkdf

import (
	"crypto/hmac"
	"hash"

	md "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
)

// Extract uses BoringSSL argument order (input keying material before salt).
func Extract(digest func() hash.Hash, secret, salt []byte) []byte {
	h := hmac.New(digest, salt)
	h.Write(secret)
	return h.Sum(nil)
}

func Expand(digest func() hash.Hash, prk, info []byte, length int) []byte {
	h := hmac.New(digest, prk)
	digestLen := h.Size()
	var previous [md.MaxMDSize]byte
	if length < 0 || digestLen <= 0 || digestLen > len(previous) || length+digestLen < length {
		return nil
	}
	n := (length + digestLen - 1) / digestLen
	if n > 255 {
		return nil
	}
	out := make([]byte, length)
	done := 0
	var ctr [1]byte
	for i := 0; i < n; i++ {
		ctr[0] = byte(i + 1)
		if i != 0 {
			h.Reset()
			h.Write(previous[:digestLen])
		}
		h.Write(info)
		h.Write(ctr[:])
		h.Sum(previous[:0])

		todo := digestLen
		if todo > length-done {
			todo = length - done
		}
		copy(out[done:], previous[:todo])
		done += todo
	}
	return out
}

func HKDF(digest func() hash.Hash, secret, salt, info []byte, length int) []byte {
	prk := Extract(digest, secret, salt)
	return Expand(digest, prk, info, length)
}
