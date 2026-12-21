// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/tls_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

// BoringSSL and QUICHE assign different values to Handshake and ZeroRTT.
func QuicEncryptionLevel(level ssl.EncryptionLevel) encryptionLevel {
	switch level {
	case ssl.EncryptionInitial:
		return initial
	case ssl.EncryptionEarlyData:
		return earlyData
	case ssl.EncryptionHandshake:
		return handshake
	case ssl.EncryptionApplication:
		return application
	default:
		return initial
	}
}

func boringEncryptionLevel(level encryptionLevel) ssl.EncryptionLevel {
	switch level {
	case initial:
		return ssl.EncryptionInitial
	case handshake:
		return ssl.EncryptionHandshake
	case earlyData:
		return ssl.EncryptionEarlyData
	case application:
		return ssl.EncryptionApplication
	default:
		return ssl.EncryptionInitial
	}
}

type tlsConnection struct {
	delegate *TLSClientHandshaker
	*ssl.QUICConn
	sslConfig qcrypto.SSLConfig
}

func (c *tlsConnection) construct(ctx *ssl.Context, delegate *TLSClientHandshaker, callbacks ssl.QUICMethod, sslConfig qcrypto.SSLConfig) (*ssl.Config, error) {
	c.delegate = delegate
	conn, config, err := ssl.NewQUICClient(ctx, callbacks)
	if err != nil {
		return nil, err
	}
	c.QUICConn = conn
	c.sslConfig = sslConfig
	c.sslConfig.ECHConfigList = bytes.Clone(sslConfig.ECHConfigList)
	c.sslConfig.TrustAnchorIDs = bytes.Clone(sslConfig.TrustAnchorIDs)
	conn.SetShedHandshakeConfig(true)
	return config, nil
}

// SSL_QUIC_METHOD callbacks use the connection's delegate directly. The
// callback receiver takes the place of TlsConnection::ConnectionFromSsl.
func (c *tlsConnection) SetReadSecret(level ssl.EncryptionLevel, suite uint16, secret []byte) error {
	return c.delegate.setReadSecret(QuicEncryptionLevel(level), suite, secret)
}

func (c *tlsConnection) SetWriteSecret(level ssl.EncryptionLevel, suite uint16, secret []byte) error {
	return c.delegate.setWriteSecret(QuicEncryptionLevel(level), suite, secret)
}

func (c *tlsConnection) AddHandshakeData(level ssl.EncryptionLevel, data []byte) error {
	return c.delegate.writeMessage(QuicEncryptionLevel(level), data)
}

// TlsHandshaker::FlushFlight has no work to do.
func (c *tlsConnection) FlushFlight() error { return nil }

func (c *tlsConnection) SendAlert(level ssl.EncryptionLevel, desc uint8) error {
	c.delegate.sendAlert(QuicEncryptionLevel(level), desc)
	return nil
}
