// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/ssl/ssl_config.{h,cc} in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
)

// SocketConfig contains the SSLConfig values selected by the proxy's
// connect job. ALPS settings are looked up only for offered ALPN protocols.
type SocketConfig struct {
	DisableCertVerificationNetworkFetches bool
	ALPNProtos                            []string
	ApplicationSettings                   map[string][]byte
	NetworkAnonymizationKey               base.NetworkAnonymizationKey
	ECHConfigList                         []byte
	disablePostHandshakePeekForTesting    bool
	TrustAnchorIDs                        []byte
	ServerPaddingToRequest                *uint16
}

func (c *SocketConfig) GetCertVerifyFlags() uint32 {
	var flags uint32
	if c.DisableCertVerificationNetworkFetches {
		flags |= cert.VerifyDisableNetworkFetches
	}
	return flags
}
