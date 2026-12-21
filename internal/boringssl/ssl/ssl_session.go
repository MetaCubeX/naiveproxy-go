// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/ssl_session.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
)

const (
	defaultSessionTimeout = 2 * 60 * 60
	defaultPSKTimeout     = 2 * 24 * 60 * 60
	defaultAuthTimeout    = 7 * 24 * 60 * 60
)

type sessionDupFlags uint8

const (
	sessionDupAuthOnly    sessionDupFlags = 0
	sessionIncludeTicket  sessionDupFlags = 1
	sessionIncludeNonAuth sessionDupFlags = 2
	sessionDupAll                         = sessionIncludeTicket | sessionIncludeNonAuth
)

type x509VerifyResult int

const (
	x509VOK                         x509VerifyResult = 0
	x509VErrApplicationVerification x509VerifyResult = 50
	x509VErrInvalidCall             x509VerifyResult = 65
)

type sessionType uint8

const (
	sessionNotResumable sessionType = iota
	sessionID
	sessionTicket
	sessionPSK
)

// Session is an immutable client cache entry after publication to NewSession.
// The cache never receives an unauthenticated or partially built session.
type Session struct {
	version, groupID, peerSignatureAlgorithm              uint16
	secret, sessionID                                     []byte
	certs                                                 [][]byte
	verifyResult                                          x509VerifyResult
	timeout, authTimeout                                  uint32
	created                                               uint64
	suite                                                 *cipherSuite
	ticket, scts, ocsp                                    []byte
	originalHandshakeHash                                 []byte
	ticketLifetimeHint, ticketAgeAdd, ticketMaxEarlyData  uint32
	earlyALPN                                             string
	localApplicationSettings, peerApplicationSettings     []byte
	extendedMasterSecret, notResumable, ticketAgeAddValid bool
	isQUIC, hasApplicationSettings, resumableAcrossNames  bool
}

func (s *Session) duplicate(dupFlags sessionDupFlags) *Session {
	newSession := new(Session)
	newSession.version = s.version
	newSession.isQUIC = s.isQUIC
	newSession.secret = bytes.Clone(s.secret)
	newSession.suite = s.suite
	if s.certs != nil {
		// SSL_SESSION_dup copies the stack, retaining each immutable CRYPTO_BUFFER.
		newSession.certs = append([][]byte(nil), s.certs...)
	}
	newSession.verifyResult = s.verifyResult
	newSession.ocsp = s.ocsp
	newSession.scts = s.scts
	newSession.peerSignatureAlgorithm = s.peerSignatureAlgorithm
	newSession.timeout = s.timeout
	newSession.authTimeout = s.authTimeout
	newSession.created = s.created

	if dupFlags&sessionIncludeNonAuth != 0 {
		newSession.sessionID = bytes.Clone(s.sessionID)
		newSession.groupID = s.groupID
		newSession.originalHandshakeHash = bytes.Clone(s.originalHandshakeHash)
		newSession.ticketLifetimeHint = s.ticketLifetimeHint
		newSession.ticketAgeAdd = s.ticketAgeAdd
		newSession.ticketMaxEarlyData = s.ticketMaxEarlyData
		newSession.extendedMasterSecret = s.extendedMasterSecret
		newSession.hasApplicationSettings = s.hasApplicationSettings
		newSession.earlyALPN = s.earlyALPN
		newSession.localApplicationSettings = bytes.Clone(s.localApplicationSettings)
		newSession.peerApplicationSettings = bytes.Clone(s.peerApplicationSettings)
	}
	if dupFlags&sessionIncludeTicket != 0 {
		newSession.ticket = bytes.Clone(s.ticket)
	}
	newSession.notResumable = true
	return newSession
}

func (s *Session) rebaseTime(now uint64) {
	if s.created > now {
		s.created = now
		s.timeout = 0
		s.authTimeout = 0
		return
	}
	delta := now - s.created
	s.created = now
	if uint64(s.timeout) < delta {
		s.timeout = 0
	} else {
		s.timeout -= uint32(delta)
	}
	if uint64(s.authTimeout) < delta {
		s.authTimeout = 0
	} else {
		s.authTimeout -= uint32(delta)
	}
}

func (s *Session) renewTimeout(now uint64, timeout uint32) {
	s.rebaseTime(now)
	if s.timeout > timeout {
		return
	}
	s.timeout = timeout
	if s.timeout > s.authTimeout {
		s.timeout = s.authTimeout
	}
}

func (s *Session) digest() digest.NID {
	return s.suite.handshakeDigest()
}

func (h *handshake) getNewSession() {
	ssl := h.ssl
	session := new(Session)
	session.version = ssl.version
	session.isQUIC = ssl.isQUIC()
	now := ssl.ctx.getCurrentTime()
	session.created = uint64(now.Unix())
	if ssl.version >= TLS13 {
		session.timeout = ssl.ctx.sessionPSKDHETimeout
		session.authTimeout = defaultAuthTimeout
	} else {
		session.timeout = ssl.ctx.SessionTimeout
		session.authTimeout = ssl.ctx.SessionTimeout
	}
	session.notResumable = true
	session.verifyResult = x509VErrInvalidCall
	h.newSession = session
	ssl.setSession(nil)
}

// SetSession retains the session offered for the initial handshake.
func (c *connection) SetSession(session *Session) {
	if c.initialHandshakeComplete || c.hs == nil || c.hs.state != stateStartConnect {
		panic("SSL_set_session after handshake start")
	}
	c.setSession(session)
}

func (c *connection) setSession(session *Session) {
	if c.session == session {
		return
	}
	c.session = session
}

// GetSession follows SSL_get_session. The caller serializes access while
// TCP False Start or QUIC early data may still be in progress.
func (c *connection) GetSession() *Session {
	if c.established != nil {
		return c.established
	}
	h := c.hs
	if h == nil {
		return nil
	}
	if h.earlySession != nil {
		return h.earlySession
	}
	return h.session()
}

func (s *Session) sessionType() sessionType {
	if s == nil || s.notResumable {
		return sessionNotResumable
	}
	if s.version >= TLS13 {
		if len(s.ticket) == 0 {
			return sessionNotResumable
		}
		return sessionPSK
	}
	if len(s.ticket) != 0 {
		return sessionTicket
	}
	if len(s.sessionID) != 0 {
		return sessionID
	}
	return sessionNotResumable
}

func (s *Session) timeValid(now uint64) bool {
	if s == nil {
		return false
	}
	if now < s.created {
		return false
	}
	return uint64(s.timeout) > now-s.created
}

func (s *Session) ShouldBeSingleUse() bool { return s.version >= TLS13 }
func (s *Session) Time() uint64 {
	if s == nil {
		return 0
	}
	return s.created
}
func (s *Session) Timeout() uint32          { return s.timeout }
func (s *Session) Get0Cipher() *cipherSuite { return s.suite }

func (s *Session) CopyWithoutEarlyData() *Session {
	if s.version < TLS13 || s.ticketMaxEarlyData == 0 {
		return s
	}
	n := s.duplicate(sessionDupAll)
	n.ticketMaxEarlyData = 0
	n.notResumable = s.notResumable
	return n
}

// Client sessions are stored by the context's NewSession callback.
func (c *connection) updateCache() {
	session := c.established
	if session.sessionType() == sessionNotResumable {
		return
	}
	if c.NewSession != nil {
		c.NewSession(session)
	}
}

// The Naive client uses X.509 certificates and retains the peer chain.
func (s *Session) hasPeerCred() bool {
	return len(s.certs) > 0
}

// SSL_CTX_set_timeout returns the previous timeout.
func (cfg *Context) SetTimeout(timeout uint32) uint32 {
	if cfg == nil {
		return 0
	}
	if timeout == 0 {
		timeout = defaultSessionTimeout
	}
	old := cfg.SessionTimeout
	cfg.SessionTimeout = timeout
	return old
}
