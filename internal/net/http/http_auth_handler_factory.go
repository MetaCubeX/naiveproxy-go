// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_auth_handler_factory.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type createReason int32

const (
	createChallenge createReason = iota
	createPreemptive
)

// The portable build has no Kerberos. The URLRequestContextBuilder
// creates the registry with null HttpAuthPreferences, so only the default
// schemes apply. The proxy supplies empty SSLInfo to every factory.
var defaultAuthSchemes = [...]string{basicAuthScheme, digestAuthScheme, ntlmAuthScheme}

type authHandlerFactory interface {
	createAuthHandler(challenge authChallengeTokenizer, target AuthTarget, networkAnonymizationKey netbase.NetworkAnonymizationKey, schemeHostPort url.SchemeHostPort, reason createReason, digestNonceCount int32) (authHandler, error)
}

type authHandlerRegistryFactory struct {
	factoryMap map[string]authHandlerFactory
}

func createAuthHandlerFromString(factory authHandlerFactory, challenge string, target AuthTarget, networkAnonymizationKey netbase.NetworkAnonymizationKey, schemeHostPort url.SchemeHostPort) (authHandler, error) {
	props := tokenizeChallenge(challenge)
	return factory.createAuthHandler(props, target, networkAnonymizationKey, schemeHostPort, createChallenge, 1)
}

func createPreemptiveAuthHandlerFromString(factory authHandlerFactory, challenge string, target AuthTarget, networkAnonymizationKey netbase.NetworkAnonymizationKey, schemeHostPort url.SchemeHostPort, digestNonceCount int32) (authHandler, error) {
	props := tokenizeChallenge(challenge)
	return factory.createAuthHandler(props, target, networkAnonymizationKey, schemeHostPort, createPreemptive, digestNonceCount)
}

func (r *authHandlerRegistryFactory) registerSchemeFactory(scheme string, factory authHandlerFactory) {
	lowerScheme := base.ToLowerASCII(scheme)
	if factory != nil {
		r.factoryMap[lowerScheme] = factory
	} else {
		delete(r.factoryMap, lowerScheme)
	}
}

func createDefaultAuthHandlerFactory() *authHandlerRegistryFactory {
	return createAuthHandlerRegistryFactory()
}

func createAuthHandlerRegistryFactory() *authHandlerRegistryFactory {
	registryFactory := &authHandlerRegistryFactory{factoryMap: make(map[string]authHandlerFactory)}
	registryFactory.registerSchemeFactory(basicAuthScheme, new(authHandlerBasicFactory))
	registryFactory.registerSchemeFactory(digestAuthScheme, new(authHandlerDigestFactory))
	ntlmFactory := new(authHandlerNTLMFactory)
	registryFactory.registerSchemeFactory(ntlmAuthScheme, ntlmFactory)
	return registryFactory
}

func (r *authHandlerRegistryFactory) createAuthHandler(challenge authChallengeTokenizer, target AuthTarget, networkAnonymizationKey netbase.NetworkAnonymizationKey, schemeHostPort url.SchemeHostPort, reason createReason, digestNonceCount int32) (authHandler, error) {
	scheme := challenge.scheme
	if scheme == "" {
		return nil, netbase.ERR_INVALID_RESPONSE
	}
	var factory authHandlerFactory
	if r.isSchemeAllowed(scheme) {
		factory = r.getSchemeFactory(scheme)
	}
	if factory == nil {
		return nil, netbase.ERR_UNSUPPORTED_AUTH_SCHEME
	}
	return factory.createAuthHandler(challenge, target, networkAnonymizationKey, schemeHostPort, reason, digestNonceCount)
}

func (r *authHandlerRegistryFactory) isSchemeAllowed(scheme string) bool {
	for _, allowed := range defaultAuthSchemes {
		if scheme == allowed {
			return true
		}
	}
	return false
}

func (r *authHandlerRegistryFactory) getSchemeFactory(scheme string) authHandlerFactory {
	lowerScheme := base.ToLowerASCII(scheme)
	return r.factoryMap[lowerScheme]
}
