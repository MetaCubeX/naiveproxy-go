// Copyright 2018 The Chromium Authors. All rights reserved.
// Copyright 2018 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of MySSLConfigService in net/tools/naive/naive_proxy_bin.cc
// in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
)

type mySSLConfigService struct {
	config  ContextConfig
	echMode base.EchMode
}

// NewNaiveConfigService uses the pinned feature defaults. The client
// advertises non-MTC trust anchor IDs and leaves post-quantum groups enabled.
func NewNaiveConfigService() ConfigService {
	return NewNaiveConfigServiceWithECHMode(base.EchOpportunistic)
}

// The Go host can require ECH for its single configured proxy.
func NewNaiveConfigServiceWithECHMode(mode base.EchMode) ConfigService {
	s := &mySSLConfigService{config: newSSLContextConfig(), echMode: mode}
	if base.TLSTrustAnchorIDs {
		var trustAnchorIDs [][]byte
		if base.NonMTCTrustAnchorIDs {
			trustAnchorIDs = cert.GetTrustAnchorIDsFromCompiledInRootStore()
		}
		// kVerifyMTCs is disabled in this build.
		s.config.trustAnchorIDs = cert.EncodeTLSRequestedTrustAnchorIDList(trustAnchorIDs)
	}
	return s
}

func (s *mySSLConfigService) GetSSLContextConfig() ContextConfig {
	return s.config.clone()
}

func (s *mySSLConfigService) GetEchMode(string) base.EchMode {
	return s.echMode
}
