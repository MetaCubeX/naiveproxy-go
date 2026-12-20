// Copyright 2014 The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/cipher/aead.cc.inc and
// include/openssl/aead.h in NaiveProxy v154.0.8037.49-5.

package aead

import (
	"crypto/cipher"
	"errors"
)

const MaxKeyLength = 80
const MaxNonceLength = 24

type Direction byte

const (
	Open Direction = iota
	Seal
)

// Algorithm describes the EVP_AEAD methods used by TLS. The only tag
// length requested by SSLAEADContext::Create is EVP_AEAD_DEFAULT_TAG_LENGTH.
type Algorithm struct {
	keyLen, nonceLen  int
	init              func(key []byte) (Context, error)
	initWithDirection func(key []byte, direction Direction) (Context, error)
}

func (a *Algorithm) KeyLength() int   { return a.keyLen }
func (a *Algorithm) NonceLength() int { return a.nonceLen }

// Context owns one TLS traffic key. The record layer serializes seals on
// that key. A key update installs a fresh context, including nonce state.
type Context interface {
	NonceSize() int
	Overhead() int
	Open(dst, nonce, in, ad []byte) ([]byte, error)
	SealInto(out, nonce, in, ad []byte) (int, error)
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
	n := len(in)
	if n > len(out) || len(extra) > len(out)-n {
		return 0, errors.New("AEAD: output too small")
	}
	if len(extra) != 0 {
		if v, ok := ctx.(interface {
			SealScatter(out, nonce, in, extra, ad []byte) (int, error)
		}); ok {
			return v.SealScatter(out, nonce, in, extra, ad)
		}
		// Go's AES-GCM primitive takes one contiguous input.
		copy(out, in)
		copy(out[n:], extra)
		in = out[:n+len(extra)]
	}
	written, err := ctx.SealInto(out, nonce, in, ad)
	if err != nil {
		return 0, err
	}
	return written - n, nil
}

// SSLAEADContext::Open supplies one in-place vector with max_out_len
// equal to in_len. On error cleanup includes the tag bytes.
func OpenInPlace(ctx Context, nonce, in, ad []byte) ([]byte, error) {
	var out []byte
	var err error
	if _, dynamic := ctx.(interface{ TagLen(int) int }); !dynamic && len(in) < ctx.Overhead() {
		err = errors.New("AEAD: bad decrypt")
	} else if len(nonce) != ctx.NonceSize() {
		err = errors.New("AEAD: invalid nonce size")
	} else {
		out, err = ctx.Open(in[:0], nonce, in, ad)
	}
	if err != nil {
		for i := range in {
			in[i] = 0
		}
		return nil, err
	}
	return out, nil
}

// primitive connects the contiguous input and output to cipher.AEAD.
type primitive struct{ cipher.AEAD }

func (p primitive) SealInto(out, nonce, in, ad []byte) (int, error) {
	if len(in) > len(out) || p.Overhead() > len(out)-len(in) {
		return 0, errors.New("AEAD: output too small")
	}
	if len(nonce) != p.NonceSize() {
		return 0, errors.New("AEAD: invalid nonce size")
	}
	sealed := p.Seal(out[:0], nonce, in, ad)
	return len(sealed), nil
}

// CBC has a variable-length tag. The extra input occupies the start of
// the output tag buffer even when the authentication tag has fixed size.
func TagLength(ctx Context, inLen, extraInLen int) (int, bool) {
	var n int
	if dynamic, ok := ctx.(interface{ TagLen(int) int }); ok {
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
