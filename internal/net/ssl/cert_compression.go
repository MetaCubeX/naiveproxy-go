// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/ssl/cert_compression.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/brotli"
)

func decompressBrotliCert(uncompressedLen int, in []byte) ([]byte, bool) {
	data := make([]byte, uncompressedLen)
	n, result := brotli.Decompress(in, data)
	if result != brotli.ResultSuccess || n != uncompressedLen {
		return nil, false
	}
	return data, true
}

func ConfigureCertificateCompression(config *bssl.Context) {
	config.AddCertCompressionAlg(bssl.CertCompression{ID: bssl.CertCompressionBrotli, Decompress: decompressBrotliCert})
}
