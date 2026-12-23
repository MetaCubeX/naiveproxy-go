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

func (c *tlsClientConnection) construct(ctx *ssl.Context, delegate *TLSClientHandshaker, sslConfig qcrypto.SSLConfig) error {
	config, err := c.tlsConnection.construct(ctx, delegate, sslConfig)
	if err != nil {
		return err
	}
	c.handshakeConfig = config
	return nil
}

// CreateClientSSLCtx configures the TLS client callbacks for this partition.
func CreateClientSSLCtx(enableEarlyData, noAESHardware bool) *ssl.Context {
	config := createQUICSSLCtx(noAESHardware)
	if config == nil {
		return nil
	}
	config.CustomVerifyCallback = verifyCallback
	config.CertCallback = clientCertRequestCallback
	config.ReverifyOnResume = true
	config.NewSessionCallback = newSessionCallback
	config.EnableEarlyData = enableEarlyData
	return config
}

func newSessionCallback(conn *ssl.Conn, session *ssl.Session) {
	connectionFromSSL(conn).delegate.insertSession(session)
}

func clientCertRequestCallback(conn *ssl.Conn) error {
	return connectionFromSSL(conn).delegate.onClientCertRequested()
}
