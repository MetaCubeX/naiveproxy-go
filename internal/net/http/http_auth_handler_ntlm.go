// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_auth_handler_ntlm.cc in NaiveProxy v154.0.8037.49-5.

package http

import "github.com/metacubex/naiveproxy-go/internal/net/base"

type authHandlerNTLM struct {
	authHandlerBase
	mechanism authNTLMMechanism
}

func (h *authHandlerNTLM) init(challenge authChallengeTokenizer, _ base.NetworkAnonymizationKey) bool {
	h.scheme = AuthSchemeNTLM
	h.scoreValue = 3
	h.properties = encryptsIdentity | isConnectionBased
	// ProxyClientSocket passes empty SSLInfo, so no channel bindings.
	return h.parseChallenge(challenge) == authorizationResultAccept
}

func (h *authHandlerNTLM) handleAnotherChallengeImpl(challenge authChallengeTokenizer) authorizationResult {
	return h.parseChallenge(challenge)
}
