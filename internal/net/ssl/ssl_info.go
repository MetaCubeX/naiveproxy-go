// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/ssl/ssl_info.h in NaiveProxy v154.0.8037.49-5.

package ssl

import "github.com/metacubex/naiveproxy-go/internal/net/cert"

type HandshakeType uint8

const (
	HandshakeUnknown HandshakeType = iota
	HandshakeResume
	HandshakeFull
)

// Info retains the peer's original chain separately from the verifier's
// selected chain. Both refer to immutable certificate buffers.
type Info struct {
	Cert, UnverifiedCert *cert.X509Certificate
	CertStatus           cert.CertStatus
	ConnectionStatus     int
	IsIssuedByKnownRoot  bool
	EncryptedClientHello bool
	HandshakeType        HandshakeType
}
