// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_auth.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type AuthTarget int32

const (
	AuthNone AuthTarget = iota - 1
	AuthProxy
	AuthServer
	AuthNumTargets
)

type authorizationResult int32

const (
	authorizationResultAccept authorizationResult = iota
	authorizationResultReject
	authorizationResultStale
	authorizationResultInvalid
	authorizationResultDifferentRealm
)

type identitySource int32

const (
	identSrcNone identitySource = iota
	identSrcPathLookup
	identSrcURL
	identSrcRealmLookup
	identSrcExternal
	identSrcDefaultCredentials
)

type AuthScheme int32

const (
	AuthSchemeBasic AuthScheme = iota
	AuthSchemeDigest
	AuthSchemeNTLM
	AuthSchemeNegotiate
	AuthSchemeSpdyProxy
	AuthSchemeMock
	AuthSchemeMax
)

var schemeNames = [AuthSchemeMax]string{
	basicAuthScheme, digestAuthScheme, ntlmAuthScheme, negotiateAuthScheme, spdyProxyAuthScheme, mockAuthScheme,
}

type authIdentity struct {
	source      identitySource
	invalid     bool
	credentials base.AuthCredentials
}

func chooseBestChallenge(httpAuthHandlerFactory authHandlerFactory, responseHeaders *ResponseHeaders, networkAnonymizationKey base.NetworkAnonymizationKey, target AuthTarget, schemeHostPort url.SchemeHostPort, disabledSchemes map[AuthScheme]bool) authHandler {
	var best authHandler
	headerName := getChallengeHeaderName(target)
	var iter int
	for {
		curChallenge, ok := responseHeaders.EnumerateHeader(&iter, headerName)
		if !ok {
			break
		}
		cur, rv := createAuthHandlerFromString(httpAuthHandlerFactory, curChallenge, target, networkAnonymizationKey, schemeHostPort)
		if rv != nil {
			continue
		}
		if cur != nil && (best == nil || best.score() < cur.score()) && !disabledSchemes[cur.authScheme()] {
			best = cur
		}
	}
	return best
}

func handleChallengeResponse(handler authHandler, responseHeaders *ResponseHeaders, target AuthTarget, disabledSchemes map[AuthScheme]bool, challengeUsed *string) authorizationResult {
	*challengeUsed = ""
	currentScheme := handler.authScheme()
	if disabledSchemes[currentScheme] {
		return authorizationResultReject
	}
	currentSchemeName := schemeToString(currentScheme)
	headerName := getChallengeHeaderName(target)
	var iter int
	for {
		challenge, ok := responseHeaders.EnumerateHeader(&iter, headerName)
		if !ok {
			break
		}
		challengeTokens := tokenizeChallenge(challenge)
		if challengeTokens.scheme != currentSchemeName {
			continue
		}
		result := handler.handleAnotherChallengeImpl(challengeTokens)
		if result != authorizationResultInvalid {
			*challengeUsed = challenge
			return result
		}
	}
	return authorizationResultReject
}

func getChallengeHeaderName(target AuthTarget) string {
	switch target {
	case AuthProxy:
		return "Proxy-Authenticate"
	case AuthServer:
		return "WWW-Authenticate"
	default:
		panic("invalid auth target")
	}
}

func getAuthorizationHeaderName(target AuthTarget) string {
	switch target {
	case AuthProxy:
		return "Proxy-Authorization"
	case AuthServer:
		return "Authorization"
	default:
		panic("invalid auth target")
	}
}

func schemeToString(scheme AuthScheme) string { return schemeNames[scheme] }
