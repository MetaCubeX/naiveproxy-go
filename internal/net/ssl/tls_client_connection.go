// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of quiche/quic/core/crypto/tls_client_connection.cc and
// tls_connection.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"

// TlsConnection::CreateSslCtx. The QUIC method is attached to each
// connection when the handshaker supplies its callbacks.
func createQUICSSLCtx(noAESHardware bool) *bssl.Context {
	config, err := bssl.NewContext(noAESHardware)
	if err != nil {
		return nil
	}
	config.SetMinProtoVersion(bssl.TLS13)
	config.SetMaxProtoVersion(bssl.TLS13)
	return config
}

// TlsClientConnection::CreateSslCtx. The handshaker binds verification,
// client certificate and session callbacks on each connection.
func createClientSSLCtx(noAESHardware bool) *bssl.Context {
	config := createQUICSSLCtx(noAESHardware)
	if config == nil {
		return nil
	}
	config.ReverifyOnResume = true
	config.EnableEarlyData = true
	return config
}
