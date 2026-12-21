// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/quic_{encrypter,decrypter}.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"errors"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
)

// TLS 1.3 SSL_CIPHER IDs include the historical SSL 3 prefix.
const (
	tls13CKAES128GCMSHA256        = 0x03001301
	tls13CKAES256GCMSHA384        = 0x03001302
	tls13CKChaCha20Poly1305SHA256 = 0x03001303
)

// QuicEncrypter and QuicDecrypter use the same suite dispatch for IETF
// QUIC. Each direction gets its own AEAD and header protection context.
func createFromCipherSuite(cipherSuite uint32) (*quicCrypter, error) {
	switch cipherSuite {
	case tls13CKAES128GCMSHA256:
		return newAES128GCMCrypter(), nil
	case tls13CKAES256GCMSHA384:
		return &quicCrypter{algorithm: aead.AES256GCM(), headerProtector: &aesBaseCrypter{keySize: 32}}, nil
	case tls13CKChaCha20Poly1305SHA256:
		return &quicCrypter{algorithm: aead.ChaCha20Poly1305(), headerProtector: new(chaChaBaseCrypter)}, nil
	default:
		return nil, errors.New("quic: unsupported cipher suite")
	}
}

func newAES128GCMCrypter() *quicCrypter {
	return &quicCrypter{algorithm: aead.AES128GCM(), headerProtector: &aesBaseCrypter{keySize: 16}}
}
