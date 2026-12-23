// Copyright (c) 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/quic_crypto_client_config.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

// quiche/common/quiche_protocol_flags_list.h
const quicDisableClientTLSZeroRTT = false

// CryptoClientConfig is owned by the session pool. Server IDs, verification
// contexts and SSLConfig belong to individual connections.
type CryptoClientConfig struct {
	ProofVerifier                    qcrypto.ProofVerifier
	SessionCache                     *qcrypto.ClientSessionCache
	TLS                              *ssl.Context
	PreferredGroups, ClientKeyShares []uint16
	ALPSUseNewCodepoint              bool
}

// NewCryptoClientConfig constructs the TLS-only client. SetDefaults for
// the pre-IETF crypto handshake is not used by the proxy.
func NewCryptoClientConfig(proofVerifier qcrypto.ProofVerifier, sessionCache *qcrypto.ClientSessionCache) *CryptoClientConfig {
	return &CryptoClientConfig{
		ProofVerifier: proofVerifier,
		SessionCache:  sessionCache,
		TLS:           CreateClientSSLCtx(!quicDisableClientTLSZeroRTT, !aead.HasAESHardware()),
	}
}
