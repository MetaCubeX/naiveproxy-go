// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

func (c *ClientContext) GetQUICSSLConfig(hostname string, echConfigList []byte) qcrypto.SSLConfig {
	echMode := c.getEchMode(hostname)
	var config qcrypto.SSLConfig
	var contextConfig sslContextConfig
	if c.sslConfigService != nil {
		contextConfig = c.sslConfigService.getSSLContextConfig()
	} else {
		contextConfig = c.sslContextConfig.clone()
	}
	switch echMode {
	case base.EchDisabled:
	case base.EchStrict:
		config.RejectUnusableECHConfig = true
		fallthrough
	case base.EchOpportunistic:
		config.ECHGreaseEnabled = true
		config.ECHConfigList = bytes.Clone(echConfigList)
	}
	if contextConfig.ShouldAdvertiseTrustAnchorIDs() {
		// The temporary context snapshot already owns these bytes.
		config.TrustAnchorIDs = contextConfig.selectAllTrustAnchorIDs()
	}
	return config
}
