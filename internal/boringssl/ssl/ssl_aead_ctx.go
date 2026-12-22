// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/ssl_aead_ctx.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"crypto/rand"
	"encoding/binary"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/mem"
)

type aeadContext struct {
	cipher                        *Cipher
	aead                          aead.Context
	fixedNonce                    []byte
	variableNonceLen              int
	variableNonceIncludedInRecord bool
	randomVariableNonce           bool
	xorFixedNonce                 bool
	omitLengthInAD                bool
	adIsHeader                    bool
}

func createAEAD(direction aead.Direction, version uint16, cipher *Cipher, encKey, macKey, fixedIV []byte) (aeadContext, error) {
	algorithm, expectedMACKeyLen, expectedFixedIVLen := cipher.getEVPAEAD(version)
	if algorithm == nil ||
		expectedFixedIVLen != len(fixedIV) ||
		expectedMACKeyLen != len(macKey) {
		return aeadContext{}, ERR_R_INTERNAL_ERROR
	}

	aeadCtx := aeadContext{cipher: cipher}
	aeadCtx.variableNonceLen = algorithm.NonceLength()
	if len(macKey) == 0 {
		aeadCtx.fixedNonce = append([]byte(nil), fixedIV...)
		if version >= TLS13 || cipher.algorithmEnc&chacha20Poly1305 != 0 {
			aeadCtx.xorFixedNonce = true
			aeadCtx.variableNonceLen = 8
		} else {
			aeadCtx.variableNonceLen -= len(fixedIV)
			aeadCtx.variableNonceIncludedInRecord = true
		}
		if version >= TLS13 {
			aeadCtx.adIsHeader = true
		}
	} else {
		var mergedKey [aead.MaxKeyLength]byte
		if len(encKey) > len(mergedKey)-len(macKey)-len(fixedIV) {
			return aeadContext{}, ERR_R_INTERNAL_ERROR
		}
		n := copy(mergedKey[:], macKey)
		n += copy(mergedKey[n:], encKey)
		n += copy(mergedKey[n:], fixedIV)
		encKey = mergedKey[:n]
		aeadCtx.variableNonceIncludedInRecord = true
		aeadCtx.randomVariableNonce = true
		aeadCtx.omitLengthInAD = true
	}

	var err error
	aeadCtx.aead, err = algorithm.InitWithDirection(encKey, direction)
	if err != nil {
		return aeadContext{}, err
	}
	return aeadCtx, nil
}

func createPlaceholderForQUIC(cipher *Cipher) aeadContext {
	return aeadContext{cipher: cipher}
}

func (a *aeadContext) isNull() bool { return a.cipher == nil }

func (a *aeadContext) explicitNonceLen() int {
	if a.variableNonceIncludedInRecord {
		return a.variableNonceLen
	}
	return 0
}

func (a *aeadContext) suffixLen(n, extra int) (int, bool) {
	if a.isNull() {
		return extra, true
	}
	return aead.TagLength(a.aead, n, extra)
}

func (a *aeadContext) ciphertextLen(inLen, extraInLen int) (int, error) {
	length, ok := a.suffixLen(inLen, extraInLen)
	if !ok {
		return 0, ERR_R_OVERFLOW
	}
	length += a.explicitNonceLen()
	length += inLen
	if length < inLen || length >= 0xffff {
		return 0, ERR_R_OVERFLOW
	}
	return length, nil
}

func (a *aeadContext) maxOverhead() int {
	if a.isNull() {
		return 0
	}
	return a.explicitNonceLen() + a.aead.Overhead()
}

func (a *aeadContext) getAdditionalData(storage *[13]byte, typ byte, version uint16, seq uint64, n int, header []byte) []byte {
	if a.adIsHeader {
		return header
	}
	binary.BigEndian.PutUint64(storage[:], seq)
	length := 8
	storage[length] = typ
	length++
	binary.BigEndian.PutUint16(storage[length:], version)
	length += 2
	if !a.omitLengthInAD {
		binary.BigEndian.PutUint16(storage[length:], uint16(n))
		length += 2
	}
	return storage[:length]
}

func (a *aeadContext) open(typ byte, version uint16, seq uint64, header, in []byte) ([]byte, error) {
	if a.isNull() {
		return in, nil
	}
	n := 0
	if !a.omitLengthInAD {
		overhead := a.maxOverhead()
		if len(in) < overhead {
			return nil, fail(SSL_AD_BAD_RECORD_MAC, SSL_R_BAD_PACKET_LENGTH)
		}
		n = len(in) - overhead
	}
	var adStorage [13]byte
	ad := a.getAdditionalData(&adStorage, typ, version, seq, n, header)
	var nonce [aead.MaxNonceLength]byte
	nonceLen := 0
	if a.xorFixedNonce {
		nonceLen = len(a.fixedNonce) - a.variableNonceLen
	} else {
		nonceLen = copy(nonce[:], a.fixedNonce)
	}
	if a.variableNonceIncludedInRecord {
		if len(in) < a.variableNonceLen {
			return nil, fail(SSL_AD_BAD_RECORD_MAC, SSL_R_BAD_PACKET_LENGTH)
		}
		copy(nonce[nonceLen:], in[:a.variableNonceLen])
		in = in[a.variableNonceLen:]
	} else {
		binary.BigEndian.PutUint64(nonce[nonceLen:], seq)
	}
	nonceLen += a.variableNonceLen
	if a.xorFixedNonce {
		for i, b := range a.fixedNonce {
			nonce[i] ^= b
		}
	}
	return aead.OpenInto(a.aead, in, nonce[:nonceLen], in, ad)
}

// sealScatter writes the prefix, body and tag to consecutive slices of out.
// TLS 1.3's inner content type is passed separately as extra.
func (a *aeadContext) sealScatter(out []byte, typ byte, version uint16, seq uint64, header, in, extra []byte) error {
	prefixLen := a.explicitNonceLen()
	suffixLen, ok := a.suffixLen(len(in), len(extra))
	if !ok {
		return SSL_R_RECORD_TOO_LARGE
	}
	if len(out) != prefixLen+len(in)+suffixLen {
		return internalError("incorrect TLS ciphertext length")
	}
	prefix := out[:prefixLen]
	out = out[prefixLen:]
	suffix := out[len(in):]
	if (len(in) != 0 && &in[0] != &out[0] && mem.BuffersAlias(in, out[:len(in)])) ||
		mem.BuffersAlias(in, prefix) || mem.BuffersAlias(in, suffix) {
		return SSL_R_OUTPUT_ALIASES_INPUT
	}
	if a.isNull() {
		copy(out, in)
		copy(suffix, extra)
		return nil
	}
	var adStorage [13]byte
	ad := a.getAdditionalData(&adStorage, typ, version, seq, len(in), header)
	var nonce [aead.MaxNonceLength]byte
	nonceLen := 0
	if a.xorFixedNonce {
		nonceLen = len(a.fixedNonce) - a.variableNonceLen
	} else {
		nonceLen = copy(nonce[:], a.fixedNonce)
	}
	if a.randomVariableNonce {
		if _, err := rand.Read(nonce[nonceLen : nonceLen+a.variableNonceLen]); err != nil {
			return err
		}
	} else {
		binary.BigEndian.PutUint64(nonce[nonceLen:], seq)
	}
	nonceLen += a.variableNonceLen
	if a.variableNonceIncludedInRecord {
		copy(prefix, nonce[len(a.fixedNonce):nonceLen])
	}
	if a.xorFixedNonce {
		for i, b := range a.fixedNonce {
			nonce[i] ^= b
		}
	}
	written, err := aead.SealScatter(a.aead, out, nonce[:nonceLen], in, extra, ad)
	if err != nil {
		return err
	}
	if written != suffixLen {
		return internalError("incorrect TLS ciphertext length")
	}
	return nil
}
