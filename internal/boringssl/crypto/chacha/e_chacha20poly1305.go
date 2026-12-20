// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/cipher/e_chacha20poly1305.cc in NaiveProxy v154.0.8037.49-5.

package chacha

import (
	"crypto/subtle"
	"errors"
)

type aeadChaCha20Poly1305 struct{ key [32]byte }

func NewPoly1305(key []byte) (*aeadChaCha20Poly1305, error) {
	if len(key) != 32 {
		return nil, errors.New("ChaCha20-Poly1305: invalid key size")
	}
	a := new(aeadChaCha20Poly1305)
	copy(a.key[:], key)
	return a, nil
}

func (a *aeadChaCha20Poly1305) Overhead() int  { return 16 }
func (a *aeadChaCha20Poly1305) NonceSize() int { return 12 }

func (s *poly1305State) updateLength(dataLen int) {
	var lengthBytes [8]byte
	for i := 0; i < len(lengthBytes); i++ {
		lengthBytes[i] = byte(dataLen)
		dataLen >>= 8
	}
	s.update(lengthBytes[:])
}

func calcTagPre(s *poly1305State, key, nonce, ad []byte) int {
	var poly1305Key [32]byte
	ChaCha20(poly1305Key[:], poly1305Key[:], key, nonce, 0)
	s.init(&poly1305Key)
	adLen := len(ad)
	s.update(ad)
	if adLen%16 != 0 {
		var padding [16]byte
		s.update(padding[:16-adLen%16])
	}
	return adLen
}

func calcTagPost(s *poly1305State, tag *[16]byte, ciphertextTotal, adLen int) {
	if ciphertextTotal%16 != 0 {
		var padding [16]byte
		s.update(padding[:16-ciphertextTotal%16])
	}
	s.updateLength(adLen)
	s.updateLength(ciphertextTotal)
	s.finish(tag)
}

func extend(dst []byte, extra int) (all, tail []byte) {
	n := len(dst) + extra
	if n <= cap(dst) {
		all = dst[:n]
	} else {
		all = make([]byte, n)
		copy(all, dst)
	}
	return all, all[len(dst):]
}

func (a *aeadChaCha20Poly1305) Seal(dst, nonce, plaintext, ad []byte) []byte {
	if len(nonce) != 12 {
		panic("ChaCha20-Poly1305: invalid nonce size")
	}
	if uint64(len(plaintext)) >= (1<<32)*64-64 {
		panic("ChaCha20-Poly1305: invalid size")
	}
	all, out := extend(dst, len(plaintext)+16)
	if _, err := a.SealInto(out, nonce, plaintext, ad); err != nil {
		panic(err)
	}
	return all
}

func (a *aeadChaCha20Poly1305) SealInto(out, nonce, in, ad []byte) (written int, err error) {
	defer func() {
		if err != nil {
			for i := range out {
				out[i] = 0
			}
		}
	}()
	if len(out) < len(in) {
		return 0, errors.New("ChaCha20-Poly1305: output too small")
	}
	vecs := [1]ioVec{{out: out[:len(in)], in: in}}
	n, err := a.sealV(vecs[:], out[len(in):], nonce, ad)
	if err != nil {
		return 0, err
	}
	return len(in) + n, nil
}

// SealScatter keeps the extra plaintext (the TLS 1.3 content type) in a
// second input vector. The caller supplies adjacent output and tag space.
func (a *aeadChaCha20Poly1305) SealScatter(out, nonce, in, extra, ad []byte) (written int, err error) {
	defer func() {
		if err != nil {
			for i := range out {
				out[i] = 0
			}
		}
	}()
	n := len(in)
	if n > len(out) || len(extra) > len(out)-n {
		return 0, errors.New("ChaCha20-Poly1305: output too small")
	}
	vecs := [2]ioVec{
		{out: out[:n], in: in},
		{out: out[n : n+len(extra)], in: extra},
	}
	tagLen, err := a.sealV(vecs[:], out[n+len(extra):], nonce, ad)
	if err != nil {
		return 0, err
	}
	return len(extra) + tagLen, nil
}

// Captured state of the whole and final callbacks passed to
// ForEachBlockRange by the portable seal and open implementations.
type blockRange struct {
	ctx        *poly1305State
	key, nonce []byte
	total      int
	block      uint32
	open       bool
}

func (b *blockRange) run(in, out []byte, final bool) {
	if b.open {
		b.ctx.update(in)
	}
	ChaCha20(out, in, b.key, b.nonce, b.block)
	if !b.open {
		b.ctx.update(out)
	}
	b.total += len(in)
	if !final {
		b.block += uint32(len(in) / 64)
	}
}

func (a *aeadChaCha20Poly1305) sealV(vecs []ioVec, outTag, nonce, ad []byte) (int, error) {
	if len(outTag) < 16 {
		return 0, errors.New("ChaCha20-Poly1305: output tag too small")
	}
	if len(nonce) != 12 {
		return 0, errors.New("ChaCha20-Poly1305: invalid nonce size")
	}
	if !isValid(vecs) || uint64(totalLength(vecs)) >= (1<<32)*64-64 {
		return 0, errors.New("ChaCha20-Poly1305: invalid size")
	}
	var ctx poly1305State
	adLen := calcTagPre(&ctx, a.key[:], nonce, ad)
	b := blockRange{ctx: &ctx, key: a.key[:], nonce: nonce, block: 1}
	b.forEachBlockRange(vecs)
	var tag [16]byte
	calcTagPost(&ctx, &tag, b.total, adLen)
	copy(outTag, tag[:])
	return len(tag), nil
}

var errBadDecrypt = errors.New("ChaCha20-Poly1305: bad decrypt")

func (a *aeadChaCha20Poly1305) Open(dst, nonce, ciphertext, ad []byte) ([]byte, error) {
	if len(nonce) != 12 {
		panic("ChaCha20-Poly1305: invalid nonce size")
	}
	if len(ciphertext) < 16 {
		return nil, errBadDecrypt
	}
	in, inTag := ciphertext[:len(ciphertext)-16], ciphertext[len(ciphertext)-16:]
	if uint64(len(in)) >= (1<<32)*64-64 {
		return nil, errBadDecrypt
	}
	all, out := extend(dst, len(in))
	vecs := [1]ioVec{{out: out, in: in}}
	if !a.openVDetached(vecs[:], nonce, inTag, ad) {
		for i := range out {
			out[i] = 0
		}
		return nil, errBadDecrypt
	}
	return all, nil
}

func (a *aeadChaCha20Poly1305) openVDetached(vecs []ioVec, nonce, inTag, ad []byte) bool {
	if len(nonce) != 12 || len(inTag) != 16 {
		return false
	}
	if !isValid(vecs) || uint64(totalLength(vecs)) >= (1<<32)*64-64 {
		return false
	}
	var ctx poly1305State
	adLen := calcTagPre(&ctx, a.key[:], nonce, ad)
	b := blockRange{ctx: &ctx, key: a.key[:], nonce: nonce, block: 1, open: true}
	b.forEachBlockRange(vecs)
	var tag [16]byte
	calcTagPost(&ctx, &tag, b.total, adLen)
	return subtle.ConstantTimeCompare(tag[:], inTag) == 1
}
