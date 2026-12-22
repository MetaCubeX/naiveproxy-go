// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

// GetQUICSSLConfig takes a fresh service snapshot for each QUIC session.
// The mode was selected for the session's host before creating the crypto stream.
func GetQUICSSLConfig(sslConfigService ConfigService, echMode base.EchMode, echConfigList []byte) qcrypto.SSLConfig {
	var config qcrypto.SSLConfig
	sslContextConfig := sslConfigService.GetSSLContextConfig()
	switch echMode {
	case base.EchDisabled:
	case base.EchStrict:
		config.RejectUnusableECHConfig = true
		fallthrough
	case base.EchOpportunistic:
		config.ECHGreaseEnabled = true
		config.ECHConfigList = bytes.Clone(echConfigList)
	}
	if sslContextConfig.ShouldAdvertiseTrustAnchorIDs() {
		// The temporary context snapshot already owns these bytes.
		config.TrustAnchorIDs = sslContextConfig.SelectAllTrustAnchorIDs()
	}
	config.ServerPaddingToRequest = sslContextConfig.RequestServerPadding()
	return config
}
