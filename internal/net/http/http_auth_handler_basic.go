// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_auth_handler_basic.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func parseRealm(tokenizer authChallengeTokenizer, realm *string) bool {
	*realm = ""
	parameters := tokenizer.paramPairs()
	for parameters.getNext() {
		if !base.EqualsCaseInsensitiveASCII(parameters.name, "realm") {
			continue
		}
		if !netbase.ConvertToUTF8AndNormalize(parameters.value(), netbase.CharsetLatin1, realm) {
			return false
		}
	}
	return parameters.valid
}

type authHandlerBasic struct{ authHandlerBase }

func (h *authHandlerBasic) init(challenge authChallengeTokenizer, _ netbase.NetworkAnonymizationKey) bool {
	h.scheme = AuthSchemeBasic
	h.scoreValue = 1
	h.properties = 0
	return h.parseChallenge(challenge)
}

func (h *authHandlerBasic) parseChallenge(challenge authChallengeTokenizer) bool {
	if challenge.scheme != basicAuthScheme {
		return false
	}
	var realm string
	if !parseRealm(challenge, &realm) {
		return false
	}
	h.realmValue = realm
	return true
}

func (h *authHandlerBasic) generateAuthTokenImpl(credentials *netbase.AuthCredentials, _ *requestInfo, authToken *string) error {
	base64UsernamePassword := base.Base64Encode(base.StrCat([]string{
		base.UTF16ToUTF8(credentials.Username()), ":", base.UTF16ToUTF8(credentials.Password()),
	}))
	*authToken = "Basic " + base64UsernamePassword
	return nil
}

func (h *authHandlerBasic) handleAnotherChallengeImpl(challenge authChallengeTokenizer) authorizationResult {
	var realm string
	if !parseRealm(challenge, &realm) {
		return authorizationResultInvalid
	}
	if h.realmValue != realm {
		return authorizationResultDifferentRealm
	}
	return authorizationResultReject
}

type authHandlerBasicFactory struct{}

func (f *authHandlerBasicFactory) createAuthHandler(challenge authChallengeTokenizer, target AuthTarget, networkAnonymizationKey netbase.NetworkAnonymizationKey, schemeHostPort url.SchemeHostPort, reason createReason, digestNonceCount int32) (authHandler, error) {
	// With null preferences Basic is also enabled over HTTP.
	tmpHandler := new(authHandlerBasic)
	if !tmpHandler.initFromChallenge(challenge, target, networkAnonymizationKey, schemeHostPort, tmpHandler.init) {
		return nil, netbase.ERR_INVALID_RESPONSE
	}
	return tmpHandler, nil
}
