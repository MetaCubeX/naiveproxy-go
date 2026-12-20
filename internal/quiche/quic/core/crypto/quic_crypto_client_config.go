// Copyright 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/quic_crypto_client_config.h in NaiveProxy v154.0.8037.49-5.

// Package crypto holds QUIC client configuration and resumable session state.
package crypto

import (
	"context"
	"strconv"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
)

// ServerID uses QuicServerId's default cache key. Unlike the authority
// used for a URL, it preserves the host exactly, including any IPv6 brackets.
type ServerID struct {
	Host     string
	Port     uint16
	cacheKey string
}

func NewServerID(host string, port uint16) ServerID {
	return ServerID{Host: host, Port: port, cacheKey: host + ":" + strconv.Itoa(int(port))}
}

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

// VerifyPeerAsync represents ProofVerifier::VerifyCertChain. Pending
// verification returns its cancellation function and ssl.ErrWantCertificateVerify.
// Both cancellation and completion run on the initiating network sequence.
type VerifyPeerAsync func(ctx context.Context, runner *chromium.SingleThreadTaskRunner, chain [][]byte, ocsp, scts []byte, callback func(error)) (cancel func(), err error)

// SSLConfig carries the session-specific QuicSSLConfig choices separately
// from the shared SSL_CTX defaults.
type SSLConfig struct {
	ECHGreaseEnabled        bool
	RejectUnusableECHConfig bool
	ECHConfigList           []byte
	TrustAnchorIDs          []byte
}

type ClientConfig struct {
	VerifyPeerAsync                  VerifyPeerAsync
	SessionCache                     *ClientSessionCache
	TLS                              *ssl.Context
	PreferredGroups, ClientKeyShares []uint16
	ALPSUseNewCodepoint              bool
	ServerID                         ServerID
	SSLConfig                        SSLConfig
}
