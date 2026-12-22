// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/tls_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"context"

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
	delegate  *TLSClientHandshaker
	SSL       *ssl.Conn
	sslConfig qcrypto.SSLConfig
}

func (c *tlsConnection) construct(ctx *ssl.Context, delegate *TLSClientHandshaker, sslConfig qcrypto.SSLConfig) (*ssl.Config, error) {
	c.delegate = delegate
	conn, config, err := ssl.NewSSL(ctx)
	if err != nil {
		return nil, err
	}
	c.SSL = conn
	c.sslConfig = sslConfig
	c.sslConfig.ECHConfigList = bytes.Clone(sslConfig.ECHConfigList)
	c.sslConfig.TrustAnchorIDs = bytes.Clone(sslConfig.TrustAnchorIDs)
	conn.SetShedHandshakeConfig(true)
	conn.SetExData(c)
	return config, nil
}

func createQUICSSLCtx(noAESHardware bool) *ssl.Context {
	config, err := ssl.NewContext(noAESHardware)
	if err != nil {
		return nil
	}
	config.SetMinProtoVersion(ssl.TLS13)
	config.SetMaxProtoVersion(ssl.TLS13)
	config.SetQUICMethod(SSLQUICMethod{})
	return config
}

func connectionFromSSL(conn *ssl.Conn) *tlsConnection {
	return conn.GetExData().(*tlsConnection)
}

func verifyCallback(ctx context.Context, conn *ssl.Conn, outAlert *byte) error {
	return connectionFromSSL(conn).delegate.verifyCert(ctx, outAlert)
}

// SSLQUICMethod is the stateless TlsConnection::kSslQuicMethod. Each
// callback obtains the owning TlsConnection from the SSL ex_data slot.
type SSLQUICMethod struct{}

func (SSLQUICMethod) SetReadSecret(conn *ssl.Conn, level ssl.EncryptionLevel, cipher *ssl.Cipher, secret []byte) bool {
	delegate := connectionFromSSL(conn).delegate
	return delegate.setReadSecret(QuicEncryptionLevel(level), cipher, secret)
}

func (SSLQUICMethod) SetWriteSecret(conn *ssl.Conn, level ssl.EncryptionLevel, cipher *ssl.Cipher, secret []byte) bool {
	delegate := connectionFromSSL(conn).delegate
	delegate.setWriteSecret(QuicEncryptionLevel(level), cipher, secret)
	return true
}

func (SSLQUICMethod) AddHandshakeData(conn *ssl.Conn, level ssl.EncryptionLevel, data []byte) bool {
	connectionFromSSL(conn).delegate.writeMessage(QuicEncryptionLevel(level), data)
	return true
}

func (SSLQUICMethod) FlushFlight(conn *ssl.Conn) bool {
	connectionFromSSL(conn).delegate.flushFlight()
	return true
}

func (SSLQUICMethod) SendAlert(conn *ssl.Conn, level ssl.EncryptionLevel, desc uint8) bool {
	connectionFromSSL(conn).delegate.sendAlert(QuicEncryptionLevel(level), desc)
	return true
}
