// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_auth_handler_digest.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type digestAlgorithm int32

const (
	algorithmUnspecified digestAlgorithm = iota
	algorithmMD5
	algorithmMD5Sess
	algorithmSHA256
	algorithmSHA256Sess
)

type qualityOfProtection int32

const (
	qopUnspecified qualityOfProtection = iota
	qopAuth
)

// Only first-round challenge parsing is reachable. No ProxyAuthCallback
// is installed to provide new credentials after a 407.
type authHandlerDigest struct {
	authHandlerBase
	nonce, domain, opaque string
	stale                 bool
	algorithm             digestAlgorithm
	qop                   qualityOfProtection
	userhash              bool
	originalRealm         string
	nonceCount            int32
}

type authHandlerDigestFactory struct{}

func (f *authHandlerDigestFactory) createAuthHandler(challenge authChallengeTokenizer, target AuthTarget, networkAnonymizationKey netbase.NetworkAnonymizationKey, schemeHostPort url.SchemeHostPort, reason createReason, digestNonceCount int32) (authHandler, error) {
	// The client nonce generator is only consulted by a later
	// GenerateAuthTokenImpl. A proxy 407 never restarts the CONNECT.
	tmpHandler := &authHandlerDigest{nonceCount: digestNonceCount}
	if !tmpHandler.initFromChallenge(challenge, target, networkAnonymizationKey, schemeHostPort, tmpHandler.init) {
		return nil, netbase.ERR_INVALID_RESPONSE
	}
	return tmpHandler, nil
}

func (d *authHandlerDigest) init(challenge authChallengeTokenizer, _ netbase.NetworkAnonymizationKey) bool {
	return d.parseChallenge(challenge)
}

func (d *authHandlerDigest) handleAnotherChallengeImpl(challenge authChallengeTokenizer) authorizationResult {
	if challenge.scheme != digestAuthScheme {
		return authorizationResultInvalid
	}
	parameters := challenge.paramPairs()
	var originalRealm string
	for parameters.getNext() {
		if base.EqualsCaseInsensitiveASCII(parameters.name, "stale") {
			if base.EqualsCaseInsensitiveASCII(parameters.value(), "true") {
				return authorizationResultStale
			}
		} else if base.EqualsCaseInsensitiveASCII(parameters.name, "realm") {
			originalRealm = parameters.value()
		}
	}
	if d.originalRealm != originalRealm {
		return authorizationResultDifferentRealm
	}
	return authorizationResultReject
}

func (d *authHandlerDigest) parseChallenge(challenge authChallengeTokenizer) bool {
	d.scheme = AuthSchemeDigest
	d.scoreValue = 2
	d.properties = encryptsIdentity
	d.stale = false
	d.algorithm = algorithmUnspecified
	d.qop = qopUnspecified
	d.realmValue, d.originalRealm, d.nonce, d.domain, d.opaque = "", "", "", "", ""
	if challenge.scheme != digestAuthScheme {
		return false
	}
	parameters := challenge.paramPairs()
	for parameters.getNext() {
		if !d.parseChallengeProperty(parameters.name, parameters.value()) {
			return false
		}
	}
	if !parameters.valid {
		return false
	}
	if d.nonce == "" {
		return false
	}
	return true
}

func (d *authHandlerDigest) parseChallengeProperty(name, value string) bool {
	if base.EqualsCaseInsensitiveASCII(name, "realm") {
		var realm string
		if !netbase.ConvertToUTF8AndNormalize(value, netbase.CharsetLatin1, &realm) {
			return false
		}
		d.realmValue = realm
		d.originalRealm = value
	} else if base.EqualsCaseInsensitiveASCII(name, "nonce") {
		d.nonce = value
	} else if base.EqualsCaseInsensitiveASCII(name, "domain") {
		d.domain = value
	} else if base.EqualsCaseInsensitiveASCII(name, "opaque") {
		d.opaque = value
	} else if base.EqualsCaseInsensitiveASCII(name, "stale") {
		d.stale = base.EqualsCaseInsensitiveASCII(value, "true")
	} else if base.EqualsCaseInsensitiveASCII(name, "algorithm") {
		if base.EqualsCaseInsensitiveASCII(value, "md5") {
			d.algorithm = algorithmMD5
		} else if base.EqualsCaseInsensitiveASCII(value, "md5-sess") {
			d.algorithm = algorithmMD5Sess
		} else if base.EqualsCaseInsensitiveASCII(value, "sha-256") {
			d.algorithm = algorithmSHA256
		} else if base.EqualsCaseInsensitiveASCII(value, "sha-256-sess") {
			d.algorithm = algorithmSHA256Sess
		} else {
			return false
		}
	} else if base.EqualsCaseInsensitiveASCII(name, "userhash") {
		d.userhash = base.EqualsCaseInsensitiveASCII(value, "true")
	} else if base.EqualsCaseInsensitiveASCII(name, "qop") {
		qopValues := newValuesIterator(value, ',', true)
		d.qop = qopUnspecified
		for qopValues.getNext() {
			if base.EqualsCaseInsensitiveASCII(qopValues.value(), "auth") {
				d.qop = qopAuth
				break
			}
		}
	}
	return true
}
