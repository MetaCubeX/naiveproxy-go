// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_auth_multi_round_parse.cc in NaiveProxy v154.0.8037.49-5.

package http

func schemeIsValid(scheme AuthScheme, challenge authChallengeTokenizer) bool {
	return challenge.scheme == schemeToString(scheme)
}

func parseFirstRoundChallenge(scheme AuthScheme, challenge authChallengeTokenizer) authorizationResult {
	if !schemeIsValid(scheme, challenge) {
		return authorizationResultInvalid
	}
	encodedAuthToken := challenge.base64Param()
	if encodedAuthToken != "" {
		return authorizationResultInvalid
	}
	return authorizationResultAccept
}
