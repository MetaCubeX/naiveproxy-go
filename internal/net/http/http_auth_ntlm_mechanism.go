// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_auth_ntlm_mechanism.cc in NaiveProxy v154.0.8037.49-5.

package http

// No ProxyAuthCallback is installed. The portable handler stops after
// the initial challenge and cannot send a first NTLM token.
type authNTLMMechanism struct {
	challengeToken string
}

func (m *authNTLMMechanism) needsIdentity() bool { return m.challengeToken == "" }

func (m *authNTLMMechanism) parseChallenge(challenge authChallengeTokenizer) authorizationResult {
	// first_token_sent_ is always false for a Naive proxy CONNECT.
	return parseFirstRoundChallenge(AuthSchemeNTLM, challenge)
}
