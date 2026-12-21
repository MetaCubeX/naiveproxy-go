// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_session_key.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

// The outbound uses SessionUsage::kProxy and a known QUIC version.
// Privacy mode, secure DNS policy and network handle are fixed.
type SessionKey struct {
	ServerID                              qcrypto.ServerID
	ProxyChain                            base.ProxyChain
	NetworkAnonymizationKey               base.NetworkAnonymizationKey
	DisableCertVerificationNetworkFetches bool
}

func NewSessionKey(hostPortPair base.HostPortPair, proxyChain base.ProxyChain, key base.NetworkAnonymizationKey, disableCertVerificationNetworkFetches bool) SessionKey {
	return SessionKey{
		ServerID:                              qcrypto.NewServerID(hostPortPair.Host, hostPortPair.Port),
		ProxyChain:                            proxyChain,
		NetworkAnonymizationKey:               key,
		DisableCertVerificationNetworkFetches: disableCertVerificationNetworkFetches,
	}
}
