// Copyright 2016 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_crypto_client_stream_factory.cc in NaiveProxy v154.0.8037.49-5.

package core

import qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"

// DefaultCryptoStreamFactory constructs the client stream in its owning
// session. HTTP/3 always supplies application state for resumption.
func (s *Session) CreateQuicCryptoClientStream(serverID qcrypto.ServerID, verifyContext *qcrypto.ProofVerifyContext, config *CryptoClientConfig, sslConfig qcrypto.SSLConfig) error {
	return s.cryptoStream.construct(serverID, s, verifyContext, config, sslConfig)
}
