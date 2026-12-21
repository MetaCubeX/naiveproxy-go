// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/tls_client_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

// The SSL object is created with the crypto stream. SNI, ALPN, transport
// parameters and session lookup wait for TlsClientHandshaker::CryptoConnect.
type tlsClientConnection struct {
	tlsConnection
	handshakeConfig *ssl.Config
}

func (c *tlsClientConnection) construct(ctx *ssl.Context, delegate *TLSClientHandshaker, callbacks ssl.QUICMethod, sslConfig qcrypto.SSLConfig) error {
	config, err := c.tlsConnection.construct(ctx, delegate, callbacks, sslConfig)
	if err != nil {
		return err
	}
	c.handshakeConfig = config

	// The shared SSL_CTX has no per-connection data. Bind the callbacks
	// that find the delegate via ConnectionFromSsl in TlsClientConnection.
	config.VerifyPeer = delegate.verifyCert
	config.ClientCertRequested = delegate.onClientCertRequested
	c.NewSession = delegate.insertSession
	return nil
}
