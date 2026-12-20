// Copyright (c) 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/crypto_handshake.h in NaiveProxy v154.0.8037.49-5.

package crypto

// NegotiatedParameters retains the TLS client fields of
// QuicCryptoNegotiatedParameters. This proxy has no QUIC Crypto handshake.
type NegotiatedParameters struct {
	CipherSuite            uint16
	KeyExchangeGroup       uint16
	PeerSignatureAlgorithm uint16
	EncryptedClientHello   bool
}
