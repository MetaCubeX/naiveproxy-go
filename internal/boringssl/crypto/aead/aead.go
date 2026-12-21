// Copyright 2014 The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/cipher/aead.cc.inc and
// include/openssl/aead.h in NaiveProxy v154.0.8037.49-5.

package aead

import "errors"

const MaxKeyLength = 80
const MaxNonceLength = 24

type Direction byte

const (
	Open Direction = iota
	Seal
)

// Algorithm describes the EVP_AEAD methods. TLS, QUIC and HPKE request
// EVP_AEAD_DEFAULT_TAG_LENGTH.
type Algorithm struct {
	keyLen, nonceLen, overhead int
	init                       func(key []byte) (Context, error)
	initWithDirection          func(key []byte, direction Direction) (Context, error)
}

func (a *Algorithm) KeyLength() int   { return a.keyLen }
func (a *Algorithm) NonceLength() int { return a.nonceLen }
func (a *Algorithm) MaxOverhead() int { return a.overhead }

// Context holds the state for a single key, including any nonce state.
type Context interface {
	NonceSize() int
	Overhead() int
	// The client needs one payload and at most one extra vector. Passing
	// both by value keeps the descriptors on the stack at the method call.
	sealV(v, extra ioVec, outTag, nonce, ad []byte) (int, error)
}

// EVP_AEAD provides openv_detached for a fixed tag and openv for a
// variable-length tag. Only the latter needs a tag_len callback.
type fixedTagContext interface {
	Context
	openVDetached(v ioVec, nonce, inTag, ad []byte) bool
}

type variableTagContext interface {
	Context
	TagLen(int) int
	openV(v ioVec, nonce, ad []byte) (int, bool)
}

func (a *Algorithm) Init(key []byte) (Context, error) {
	if a.init == nil {
		return nil, errors.New("AEAD: no direction set")
	}
	return a.InitWithDirection(key, Open)
}

func (a *Algorithm) InitWithDirection(key []byte, direction Direction) (Context, error) {
	if len(key) != a.keyLen {
		return nil, errors.New("AEAD: unsupported key size")
	}
	var ctx Context
	var err error
	if a.init != nil {
		ctx, err = a.init(key)
	} else {
		ctx, err = a.initWithDirection(key, direction)
	}
	if err != nil {
		return nil, err
	}
	return ctx, nil
}

// EVP_AEAD_CTX_seal. The input and tag occupy adjacent output spans.
func SealInto(ctx Context, out, nonce, in, ad []byte) (written int, err error) {
	defer func() {
		if err != nil {
			for i := range out {
				out[i] = 0
			}
		}
	}()
	if len(out) < len(in) {
		return 0, errors.New("AEAD: output too small")
	}
	v := ioVec{in: in, out: out[:len(in)]}
	n, err := ctx.sealV(v, ioVec{}, out[len(in):], nonce, ad)
	if err != nil {
		return 0, err
	}
	return len(in) + n, nil
}

// TLS uses adjacent output vectors. A TLS 1.3 content type in extra
// occupies the start of the suffix, followed by the authentication tag.
func SealScatter(ctx Context, out, nonce, in, extra, ad []byte) (suffixLen int, err error) {
	defer func() {
		if err != nil {
			for i := range out {
				out[i] = 0
			}
		}
	}()
	if len(out) < len(in) {
		return 0, errors.New("AEAD: output too small")
	}
	outTag := out[len(in):]
	if len(outTag) < len(extra) {
		return 0, errors.New("AEAD: output too small")
	}
	extraOut, tagOnlyOut := outTag[:len(extra)], outTag[len(extra):]
	v := ioVec{in: in, out: out[:len(in)]}
	extraVec := ioVec{in: extra, out: extraOut}
	n, err := ctx.sealV(v, extraVec, tagOnlyOut, nonce, ad)
	if err != nil {
		return 0, err
	}
	return len(extra) + n, nil
}

var errBadDecrypt = errors.New("AEAD: bad decrypt")

// EVP_AEAD_CTX_open. The record layer opens in place. QUIC supplies a
// separate plaintext buffer. On failure both clear the entire output.
func OpenInto(ctx Context, out, nonce, in, ad []byte) (plaintext []byte, err error) {
	defer func() {
		if err != nil {
			for i := range out {
				out[i] = 0
			}
		}
	}()
	if fixed, ok := ctx.(fixedTagContext); ok {
		tagLen := ctx.Overhead()
		if len(in) < tagLen {
			return nil, errBadDecrypt
		}
		plaintextLen := len(in) - tagLen
		if len(out) < plaintextLen {
			return nil, errors.New("AEAD: output too small")
		}
		v := ioVec{in: in[:plaintextLen], out: out[:plaintextLen]}
		if !fixed.openVDetached(v, nonce, in[plaintextLen:], ad) {
			return nil, errBadDecrypt
		}
		return out[:plaintextLen], nil
	}
	if len(out) < len(in) {
		return nil, errors.New("AEAD: output too small")
	}
	// Only TLS CBC uses a variable-length suffix.
	v := ioVec{in: in, out: out[:len(in)]}
	dynamic, ok := ctx.(variableTagContext)
	if !ok {
		return nil, errBadDecrypt
	}
	n, ok := dynamic.openV(v, nonce, ad)
	if !ok {
		return nil, errBadDecrypt
	}
	return out[:n], nil
}

// CBC has a variable-length tag. The extra input occupies the start of
// the output tag buffer even when the authentication tag has fixed size.
func TagLength(ctx Context, inLen, extraInLen int) (int, bool) {
	var n int
	if dynamic, ok := ctx.(variableTagContext); ok {
		if inLen+extraInLen < inLen {
			return 0, false
		}
		n = dynamic.TagLen(inLen + extraInLen)
	} else {
		n = ctx.Overhead()
	}
	if extraInLen+n < extraInLen {
		return 0, false
	}
	return extraInLen + n, true
}
