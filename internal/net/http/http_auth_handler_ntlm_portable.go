// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_auth_handler_ntlm_portable.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type authHandlerNTLMFactory struct{}

func (f *authHandlerNTLMFactory) createAuthHandler(challenge authChallengeTokenizer, target AuthTarget, networkAnonymizationKey base.NetworkAnonymizationKey, schemeHostPort url.SchemeHostPort, reason createReason, digestNonceCount int32) (authHandler, error) {
	if reason == createPreemptive {
		return nil, base.ERR_UNSUPPORTED_AUTH_SCHEME
	}
	tmpHandler := new(authHandlerNTLM)
	if !tmpHandler.initFromChallenge(challenge, target, networkAnonymizationKey, schemeHostPort, tmpHandler.init) {
		return nil, base.ERR_INVALID_RESPONSE
	}
	return tmpHandler, nil
}

func (h *authHandlerNTLM) needsIdentity() bool {
	return h.mechanism.needsIdentity()
}

func (h *authHandlerNTLM) allowsDefaultCredentials() bool { return false }

func (h *authHandlerNTLM) parseChallenge(challenge authChallengeTokenizer) authorizationResult {
	return h.mechanism.parseChallenge(challenge)
}
