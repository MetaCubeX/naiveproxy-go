// Copyright 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/quic_crypto_client_config.h in NaiveProxy v154.0.8037.49-5.

// Package crypto holds QUIC client configuration and resumable session state.
package crypto

import "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"

// TransportParameters is the copy and comparison interface used by
// QuicClientSessionCache. The QUIC core owns the concrete parameter type.
type TransportParameters interface {
	Clone() TransportParameters
	Equal(other TransportParameters) bool
}

type ResumptionState struct {
	TLSSession       *ssl.Session
	TransportParams  TransportParameters
	ApplicationState []byte
	Token            []byte
}
