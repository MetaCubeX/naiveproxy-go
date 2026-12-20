// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/ssl/ssl_cipher_suite_names.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"

type obsoleteSSLMask uint8

const (
	obsoleteSSLNone            obsoleteSSLMask = 0
	obsoleteSSLMaskKeyExchange obsoleteSSLMask = 1 << 1
	obsoleteSSLMaskCipher      obsoleteSSLMask = 1 << 2
)

func obsoleteSSLStatusForCipherSuite(id uint16) obsoleteSSLMask {
	status := obsoleteSSLNone
	cipher := bssl.GetCipherByValue(id)
	if cipher == nil {
		status |= obsoleteSSLMaskKeyExchange
		status |= obsoleteSSLMaskCipher
		return status
	}
	if cipher.KeyExchangeNID() == bssl.NIDKXRSA {
		status |= obsoleteSSLMaskKeyExchange
	}
	if !cipher.IsAEAD() {
		status |= obsoleteSSLMaskCipher
	}
	return status
}

func IsTLSCipherSuiteAllowedByHTTP2(id uint16) bool {
	return obsoleteSSLStatusForCipherSuite(id) == obsoleteSSLNone
}
