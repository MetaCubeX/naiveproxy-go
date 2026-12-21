// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_crypto_client_stream.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"

// The client only uses IETF QUIC. Embed its TLS handshaker for the
// forwarding methods on QuicCryptoClientStream, including CryptoConnect.
type quicCryptoClientStream struct {
	quicCryptoStream
	TLSClientHandshaker
}

func (stream *quicCryptoClientStream) construct(session *Session, config *qcrypto.ClientConfig) error {
	handshaker := &stream.TLSClientHandshaker
	stream.quicCryptoStream.initialize(handshaker)
	handshaker.session = session
	return handshaker.Initialize(config, &handshaker.tlsConnection)
}
