// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/cipher/aead.cc.inc in NaiveProxy v154.0.8037.49-5.

package tlscbc

import "errors"

// CBC uses a single input vector. The caller provides contiguous
// output and tag storage. Clear both on failure.
func (a *Context) SealInto(out, nonce, in, ad []byte) (written int, err error) {
	defer func() {
		if err != nil {
			for i := range out {
				out[i] = 0
			}
		}
	}()
	if len(out) < len(in) {
		return 0, errors.New("TLS CBC: output too small")
	}
	n, err := a.sealV(out[:len(in)], out[len(in):], nonce, in, ad)
	if err != nil {
		return 0, err
	}
	return len(in) + n, nil
}

// A variable-length tag uses EVP_AEAD_CTX_openv with the entire input
// vector. Its cleanup covers every failure, including malformed records
// rejected before decryption. Only the output vector belongs to the AEAD.
func (a *Context) Open(dst, nonce, in, ad []byte) ([]byte, error) {
	if len(in) > 65535 {
		return nil, errBadDecrypt
	}
	prefix := len(dst)
	dst = append(dst, in...)
	out := dst[prefix:]
	n, ok := a.openV(out, nonce, ad)
	if !ok {
		for i := range out {
			out[i] = 0
		}
		return nil, errBadDecrypt
	}
	return dst[:prefix+n], nil
}
