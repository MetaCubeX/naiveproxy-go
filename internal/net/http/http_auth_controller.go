// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_auth_controller.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type invalidateHandlerAction int32

const (
	invalidateHandlerAndCachedCredentials invalidateHandlerAction = iota
	invalidateHandlerAndDisableScheme
	invalidateHandler
)

type authController struct {
	target                  AuthTarget
	authURL                 url.GURL
	authSchemeHostPort      url.SchemeHostPort
	authPath                string
	networkAnonymizationKey base.NetworkAnonymizationKey
	handler                 authHandler
	identity                authIdentity
	authToken               string
	authInfo                *base.AuthChallengeInfo
	defaultCredentialsUsed  bool
	httpAuthCache           *AuthCache
	httpAuthHandlerFactory  authHandlerFactory
	disabledSchemes         map[AuthScheme]bool
}

func newAuthController(target AuthTarget, authURL url.GURL, networkAnonymizationKey base.NetworkAnonymizationKey, httpAuthCache *AuthCache, httpAuthHandlerFactory authHandlerFactory) *authController {
	return &authController{
		target:                  target,
		authURL:                 authURL,
		authSchemeHostPort:      url.SchemeHostPortFromURL(authURL),
		authPath:                authURL.Path(),
		networkAnonymizationKey: networkAnonymizationKey,
		identity:                authIdentity{invalid: true},
		httpAuthCache:           httpAuthCache,
		httpAuthHandlerFactory:  httpAuthHandlerFactory,
	}
}

func (a *authController) maybeGenerateAuthToken(request *requestInfo) error {
	needsAuth := a.haveAuth() || a.selectPreemptiveAuth()
	if !needsAuth {
		return nil
	}
	var credentials *base.AuthCredentials
	if a.identity.source != identSrcDefaultCredentials {
		credentials = &a.identity.credentials
	}
	rv := generateAuthToken(a.handler, credentials, request, &a.authToken)
	return a.handleGenerateTokenResult(rv)
}

func (a *authController) selectPreemptiveAuth() bool {
	if a.authURL.HasUsername() {
		return false
	}
	c := a.httpAuthCache
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.lookupByPath(a.authSchemeHostPort, a.target, a.networkAnonymizationKey, a.authPath)
	if entry == nil {
		return false
	}
	handlerPreemptive, rvCreate := createPreemptiveAuthHandlerFromString(a.httpAuthHandlerFactory, entry.authChallenge, a.target, a.networkAnonymizationKey, a.authSchemeHostPort, entry.incrementNonceCount())
	if rvCreate != nil {
		return false
	}
	a.identity.source = identSrcPathLookup
	a.identity.invalid = false
	a.identity.credentials = entry.credentials
	a.handler = handlerPreemptive
	return true
}

func (a *authController) addAuthorizationHeader(authorizationHeaders *RequestHeaders) {
	if a.authToken != "" {
		authorizationHeaders.SetHeader(getAuthorizationHeaderName(a.target), a.authToken)
		a.authToken = ""
	}
}

func (a *authController) handleAuthChallenge(headers *ResponseHeaders, doNotSendServerAuth, establishingTunnel bool) error {
	// The preemptive Basic handler is not connection based. The proxy
	// socket provides empty SSLInfo on the first (and only) 407.
	if a.haveAuth() {
		var challengeUsed string
		result := handleChallengeResponse(a.handler, headers, a.target, a.disabledSchemes, &challengeUsed)
		switch result {
		case authorizationResultAccept:
		case authorizationResultInvalid:
			a.invalidateCurrentHandler(invalidateHandlerAndCachedCredentials)
		case authorizationResultReject:
			a.invalidateCurrentHandler(invalidateHandlerAndCachedCredentials)
		case authorizationResultStale:
			if a.httpAuthCache.updateStaleChallenge(a.authSchemeHostPort, a.target, a.handler.realm(), a.handler.authScheme(), a.networkAnonymizationKey, challengeUsed) {
				a.invalidateCurrentHandler(invalidateHandler)
			} else {
				a.invalidateCurrentHandler(invalidateHandlerAndCachedCredentials)
			}
		case authorizationResultDifferentRealm:
			if a.identity.source == identSrcPathLookup {
				a.invalidateCurrentHandler(invalidateHandler)
			} else {
				a.invalidateCurrentHandler(invalidateHandlerAndCachedCredentials)
			}
		}
	}
	a.identity.invalid = true
	canSendAuth := a.target != AuthServer || !doNotSendServerAuth
	for {
		if a.handler == nil && canSendAuth {
			a.handler = chooseBestChallenge(a.httpAuthHandlerFactory, headers, a.networkAnonymizationKey, a.target, a.authSchemeHostPort, a.disabledSchemes)
		}
		if a.handler == nil {
			if establishingTunnel {
				return base.ERR_PROXY_AUTH_UNSUPPORTED
			}
			return nil
		}
		if a.handler.needsIdentity() {
			a.selectNextAuthIdentityToTry()
		} else {
			a.identity.invalid = false
		}
		if a.identity.invalid {
			if !a.handler.allowsExplicitCredentials() {
				a.invalidateCurrentHandler(invalidateHandlerAndDisableScheme)
			} else {
				a.populateAuthChallenge()
			}
		}
		if a.handler != nil {
			break
		}
	}
	return nil
}

func (a *authController) haveAuth() bool { return a.handler != nil && !a.identity.invalid }

func (a *authController) invalidateCurrentHandler(action invalidateHandlerAction) {
	switch action {
	case invalidateHandlerAndCachedCredentials:
		a.invalidateRejectedAuthFromCache()
	case invalidateHandlerAndDisableScheme:
		a.disableAuthScheme(a.handler.authScheme())
	case invalidateHandler:
		// PrepareIdentityForReuse does nothing for path and realm lookups.
	}
	a.handler = nil
	a.identity = authIdentity{invalid: true}
}

func (a *authController) invalidateRejectedAuthFromCache() {
	a.httpAuthCache.remove(a.authSchemeHostPort, a.target, a.handler.realm(), a.handler.authScheme(), a.networkAnonymizationKey, a.identity.credentials)
}

func (a *authController) selectNextAuthIdentityToTry() bool {
	// AUTH_PROXY excludes embedded origin-server credentials.
	c := a.httpAuthCache
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.lookup(a.authSchemeHostPort, a.target, a.handler.realm(), a.handler.authScheme(), a.networkAnonymizationKey)
	if entry != nil {
		a.identity.source = identSrcRealmLookup
		a.identity.invalid = false
		a.identity.credentials = entry.credentials
		return true
	}
	if !a.defaultCredentialsUsed && a.handler.allowsDefaultCredentials() {
		a.identity.source = identSrcDefaultCredentials
		a.identity.invalid = false
		a.defaultCredentialsUsed = true
		return true
	}
	return false
}

func (a *authController) populateAuthChallenge() {
	a.authInfo = &base.AuthChallengeInfo{}
	a.authInfo.IsProxy = a.target == AuthProxy
	a.authInfo.Challenger = a.authSchemeHostPort
	a.authInfo.Scheme = schemeToString(a.handler.authScheme())
	a.authInfo.Realm = a.handler.realm()
	a.authInfo.Path = a.authPath
	a.authInfo.Challenge = a.handler.challenge()
}

func (a *authController) handleGenerateTokenResult(result error) error {
	switch result {
	case base.ERR_INVALID_HANDLE, base.ERR_INVALID_AUTH_CREDENTIALS:
		a.invalidateCurrentHandler(invalidateHandlerAndCachedCredentials)
		a.authToken = ""
		return nil
	case base.ERR_MISSING_AUTH_CREDENTIALS:
		if !a.handler.allowsExplicitCredentials() {
			a.invalidateCurrentHandler(invalidateHandlerAndDisableScheme)
		} else {
			a.invalidateCurrentHandler(invalidateHandlerAndCachedCredentials)
		}
		a.authToken = ""
		return nil
	case base.ERR_UNSUPPORTED_AUTH_SCHEME, base.ERR_UNEXPECTED_SECURITY_LIBRARY_STATUS, base.ERR_UNDOCUMENTED_SECURITY_LIBRARY_STATUS, base.ERR_MISCONFIGURED_AUTH_ENVIRONMENT:
		a.invalidateCurrentHandler(invalidateHandlerAndDisableScheme)
		a.authToken = ""
		return nil
	default:
		return result
	}
}

func (a *authController) takeAuthInfo(other **base.AuthChallengeInfo) {
	a.authInfo, *other = *other, a.authInfo
}

func (a *authController) disableAuthScheme(scheme AuthScheme) {
	if a.disabledSchemes == nil {
		a.disabledSchemes = make(map[AuthScheme]bool)
	}
	a.disabledSchemes[scheme] = true
}
