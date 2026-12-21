// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/tls/kdf.cc.inc in NaiveProxy v154.0.8037.49-5.

package hkdf

import (
	"crypto/hmac"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	md "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
)

func tls1PHash(out []byte, digest *md.MD, secret, label, seed1, seed2 []byte) {
	ctx := hmac.New(digest.HashFunc(), secret)
	chunk := ctx.Size()
	var a1, block [md.MaxMDSize]byte
	ctx.Write(label)
	ctx.Write(seed1)
	ctx.Write(seed2)
	ctx.Sum(a1[:0])

	for {
		ctx.Reset()
		ctx.Write(a1[:chunk])
		ctx.Write(label)
		ctx.Write(seed1)
		ctx.Write(seed2)
		ctx.Sum(block[:0])
		n := chunk
		if n > len(out) {
			n = len(out)
		}
		for i := 0; i < n; i++ {
			out[i] ^= block[i]
		}
		out = out[n:]
		if len(out) == 0 {
			break
		}

		// Go's HMAC does not expose HMAC_CTX_copy_ex. Rebuild ctx_tmp
		// from the same A1 before finalizing it for the next block.
		ctx.Reset()
		ctx.Write(a1[:chunk])
		ctx.Sum(a1[:0])
	}
	for i := range a1 {
		a1[i] = 0
	}
}

// TLS1PRF only needs the single-digest case for TLS 1.2.
func TLS1PRF(digest *md.MD, secret []byte, label string, seed1, seed2 []byte, length int) []byte {
	if length < 0 {
		return nil
	}
	if length == 0 {
		return []byte{}
	}
	out := make([]byte, length)
	tls1PHash(out, digest, secret, []byte(label), seed1, seed2)
	return out
}

// ExpandLabel implements CRYPTO_tls13_hkdf_expand_label for TLS and QUIC.
func ExpandLabel(digest *md.MD, secret []byte, label string, context []byte, length int) []byte {
	const protocolLabel = "tls13 "
	var cbb, child bs.CBB
	var hkdfLabel []byte
	if length < 0 || length > 65535 || len(label) > 255-len(protocolLabel) || len(context) > 255 {
		return nil
	}
	cbb.Zero()
	if !cbb.Init(2+1+len(protocolLabel)+len(label)+1+len(context)) ||
		!cbb.AddU16(uint16(length)) ||
		!cbb.AddU8LengthPrefixed(&child) ||
		!child.AddBytes([]byte(protocolLabel)) ||
		!child.AddBytes([]byte(label)) ||
		!cbb.AddU8LengthPrefixed(&child) ||
		!child.AddBytes(context) ||
		!cbb.Finish(&hkdfLabel) {
		cbb.Cleanup()
		return nil
	}
	return Expand(digest, secret, hkdfLabel, length)
}
