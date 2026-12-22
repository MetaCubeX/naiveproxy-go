// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_auth_handler.{h,cc} in NaiveProxy v154.0.8037.49-5.

package http

import (
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// All proxy challenge handlers parse the first challenge. Only the
// preemptive Basic handler receives credentials in this outbound.
type authHandler interface {
	handleAnotherChallengeImpl(authChallengeTokenizer) authorizationResult
	needsIdentity() bool
	allowsDefaultCredentials() bool
	allowsExplicitCredentials() bool
	authScheme() AuthScheme
	realm() string
	challenge() string
	score() int
}

// GenerateAuthTokenImpl is reached only for preemptive Basic. A proxy
// challenge does not install credentials or restart the CONNECT.
type authTokenGenerator interface {
	generateAuthTokenImpl(*base.AuthCredentials, *requestInfo, *string) error
}

const (
	encryptsIdentity  int32 = 1 << 0
	isConnectionBased int32 = 1 << 1
)

type authHandlerBase struct {
	scheme         AuthScheme
	realmValue     string
	challengeValue string
	schemeHostPort url.SchemeHostPort
	scoreValue     int
	target         AuthTarget
	properties     int32
}

// The factory passes the concrete handler's Init method.
func (h *authHandlerBase) initFromChallenge(challenge authChallengeTokenizer, target AuthTarget, networkAnonymizationKey base.NetworkAnonymizationKey, schemeHostPort url.SchemeHostPort, init func(authChallengeTokenizer, base.NetworkAnonymizationKey) bool) bool {
	h.schemeHostPort = schemeHostPort
	h.target = target
	h.scoreValue = -1
	h.properties = -1
	h.challengeValue = challenge.challenge
	return init(challenge, networkAnonymizationKey)
}

// HttpAuthHandler::GenerateAuthToken. The outbound's token generator
// always completes synchronously and has no pending callback to retain.
func generateAuthToken(handler authHandler, credentials *base.AuthCredentials, request *requestInfo, authToken *string) error {
	generator, ok := handler.(authTokenGenerator)
	if !ok {
		return base.ERR_UNEXPECTED
	}
	return generator.generateAuthTokenImpl(credentials, request, authToken)
}

func (h *authHandlerBase) authScheme() AuthScheme        { return h.scheme }
func (h *authHandlerBase) realm() string                 { return h.realmValue }
func (h *authHandlerBase) challenge() string             { return h.challengeValue }
func (h *authHandlerBase) score() int                    { return h.scoreValue }
func (*authHandlerBase) needsIdentity() bool             { return true }
func (*authHandlerBase) allowsDefaultCredentials() bool  { return false }
func (*authHandlerBase) allowsExplicitCredentials() bool { return true }
