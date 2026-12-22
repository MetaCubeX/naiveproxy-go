// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/cipher/e_chacha20poly1305.cc in NaiveProxy v154.0.8037.49-5.

package aead

import (
	"crypto/subtle"
	"errors"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/chacha"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/poly1305"
)

type aeadChaCha20Poly1305 struct{ key [32]byte }

func initChaCha20Poly1305(key []byte) (Context, error) {
	c20Ctx := new(aeadChaCha20Poly1305)
	// TLS and QUIC use the default full-length Poly1305 tag.
	if len(key) != len(c20Ctx.key) {
		return nil, errors.New("ChaCha20-Poly1305: invalid key size")
	}
	copy(c20Ctx.key[:], key)
	return c20Ctx, nil
}

func poly1305UpdateLength(s *poly1305.State, dataLen int) {
	var lengthBytes [8]byte
	for i := 0; i < len(lengthBytes); i++ {
		lengthBytes[i] = byte(dataLen)
		dataLen >>= 8
	}
	s.Update(lengthBytes[:])
}

func calcTagPre(s *poly1305.State, key, nonce, ad []byte) int {
	var poly1305Key [32]byte
	chacha.ChaCha20(poly1305Key[:], poly1305Key[:], key, nonce, 0)
	s.Init(&poly1305Key)
	adLen := len(ad)
	s.Update(ad)
	if adLen%16 != 0 {
		var padding [16]byte
		s.Update(padding[:16-adLen%16])
	}
	return adLen
}

func calcTagPost(s *poly1305.State, tag *[16]byte, ciphertextTotal, adLen int) {
	if ciphertextTotal%16 != 0 {
		var padding [16]byte
		s.Update(padding[:16-ciphertextTotal%16])
	}
	poly1305UpdateLength(s, adLen)
	poly1305UpdateLength(s, ciphertextTotal)
	s.Finish(tag)
}

func chacha20Poly1305SealV(key []byte, vecs []ioVec, outTag, nonce, ad []byte) (int, error) {
	if len(outTag) < 16 {
		return 0, errors.New("ChaCha20-Poly1305: output tag too small")
	}
	if len(nonce) != 12 {
		return 0, errors.New("ChaCha20-Poly1305: invalid nonce size")
	}
	if uint64(totalLength(vecs)) >= (1<<32)*64-64 {
		return 0, errors.New("ChaCha20-Poly1305: invalid size")
	}
	var ctx poly1305.State
	adLen := calcTagPre(&ctx, key, nonce, ad)
	ciphertextTotal := 0
	block := uint32(1)
	forEachBlockRange(64, vecs, func(in, out []byte) bool {
		chacha.ChaCha20(out, in, key, nonce, block)
		ctx.Update(out)
		ciphertextTotal += len(in)
		block += uint32(len(in) / 64)
		return true
	}, func(in, out []byte) bool {
		chacha.ChaCha20(out, in, key, nonce, block)
		ctx.Update(out)
		ciphertextTotal += len(in)
		return true
	})
	var tag [16]byte
	calcTagPost(&ctx, &tag, ciphertextTotal, adLen)
	copy(outTag, tag[:])
	return len(tag), nil
}

func (a *aeadChaCha20Poly1305) sealV(v, extra ioVec, outTag, nonce, ad []byte) (int, error) {
	vecs := [2]ioVec{v, extra}
	count := 1
	if len(extra.in) != 0 {
		count = 2
	}
	return chacha20Poly1305SealV(a.key[:], vecs[:count], outTag, nonce, ad)
}

func chacha20Poly1305OpenVDetached(key []byte, vecs []ioVec, nonce, inTag, ad []byte) bool {
	if len(nonce) != 12 {
		return false
	}
	if len(inTag) != 16 {
		return false
	}
	if uint64(totalLength(vecs)) >= (1<<32)*64-64 {
		return false
	}
	var ctx poly1305.State
	adLen := calcTagPre(&ctx, key, nonce, ad)
	ciphertextTotal := 0
	block := uint32(1)
	forEachBlockRange(64, vecs, func(in, out []byte) bool {
		ctx.Update(in)
		chacha.ChaCha20(out, in, key, nonce, block)
		ciphertextTotal += len(in)
		block += uint32(len(in) / 64)
		return true
	}, func(in, out []byte) bool {
		ctx.Update(in)
		chacha.ChaCha20(out, in, key, nonce, block)
		ciphertextTotal += len(in)
		return true
	})
	var tag [16]byte
	calcTagPost(&ctx, &tag, ciphertextTotal, adLen)
	if subtle.ConstantTimeCompare(tag[:], inTag) != 1 {
		return false
	}
	return true
}

func (a *aeadChaCha20Poly1305) openVDetached(v ioVec, nonce, inTag, ad []byte) bool {
	return chacha20Poly1305OpenVDetached(a.key[:], []ioVec{v}, nonce, inTag, ad)
}

func (a *aeadChaCha20Poly1305) Overhead() int  { return 16 }
func (a *aeadChaCha20Poly1305) NonceSize() int { return 12 }

var chaCha20Poly1305 = Algorithm{keyLen: 32, nonceLen: 12, overhead: 16, init: initChaCha20Poly1305}

func ChaCha20Poly1305() *Algorithm { return &chaCha20Poly1305 }
