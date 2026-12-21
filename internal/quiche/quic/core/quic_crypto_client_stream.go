// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_crypto_client_stream.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"context"

	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

// The client only uses IETF QUIC. Embed its TLS handshaker for the
// forwarding methods on QuicCryptoClientStream.
type quicCryptoClientStream struct {
	quicCryptoStream
	TLSClientHandshaker
}

func (stream *quicCryptoClientStream) construct(serverID qcrypto.ServerID, session *Session, verifyContext *qcrypto.ProofVerifyContext, config *CryptoClientConfig, sslConfig qcrypto.SSLConfig) error {
	handshaker := &stream.TLSClientHandshaker
	stream.quicCryptoStream.initialize(handshaker)
	handshaker.session = session
	return handshaker.Initialize(serverID, verifyContext, config, sslConfig)
}

func (stream *quicCryptoClientStream) cryptoConnect(ctx context.Context) error {
	return stream.TLSClientHandshaker.CryptoConnect(ctx, nil)
}

// QuicChromiumClientSession inherits ProofHandler's default implementation.
// It does not suspend the handshake to supply a certificate.
func (*Session) onCertificateRequested([]string) bool { return false }
