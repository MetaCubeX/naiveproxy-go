// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/ssl_session.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
)

func (s *Session) duplicate(dupFlags sessionDupFlags) *Session {
	newSession := new(Session)
	newSession.sslVersion = s.sslVersion
	newSession.isQUIC = s.isQUIC
	newSession.secret = bytes.Clone(s.secret)
	newSession.cipher = s.cipher
	if s.certs != nil {
		// SSL_SESSION_dup copies the stack, retaining each immutable CRYPTO_BUFFER.
		newSession.certs = append([][]byte(nil), s.certs...)
	}
	newSession.verifyResult = s.verifyResult
	newSession.ocspResponse = s.ocspResponse
	newSession.signedCertTimestampList = s.signedCertTimestampList
	newSession.peerSignatureAlgorithm = s.peerSignatureAlgorithm
	newSession.timeout = s.timeout
	newSession.authTimeout = s.authTimeout
	newSession.time = s.time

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

func (s *Session) rebaseTime(ssl *Conn) {
	now := uint64(ssl.ctx.getCurrentTime().Unix())
	if s.time > now {
		s.time = now
		s.timeout = 0
		s.authTimeout = 0
		return
	}
	delta := now - s.time
	s.time = now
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

func (s *Session) renewTimeout(ssl *Conn, timeout uint32) {
	s.rebaseTime(ssl)
	if s.timeout > timeout {
		return
	}
	s.timeout = timeout
	if s.timeout > s.authTimeout {
		s.timeout = s.authTimeout
	}
}

func (s *Session) digest() *digest.MD {
	return s.cipher.handshakeDigest()
}

func (h *handshake) getNewSession() {
	ssl := h.ssl
	session := new(Session)
	session.sslVersion = ssl.version
	session.isQUIC = ssl.isQUIC()
	now := ssl.ctx.getCurrentTime()
	session.time = uint64(now.Unix())
	if ssl.version >= TLS13 {
		session.timeout = ssl.ctx.sessionPSKDHETimeout
		session.authTimeout = defaultSessionAuthTimeout
	} else {
		session.timeout = ssl.ctx.SessionTimeout
		session.authTimeout = ssl.ctx.SessionTimeout
	}
	session.notResumable = true
	session.verifyResult = x509VErrInvalidCall
	h.newSession = session
	ssl.setSession(nil)
}

func (s *Session) sessionType() sessionType {
	if s == nil || s.notResumable {
		return sessionNotResumable
	}
	if s.sslVersion >= TLS13 {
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

func (s *Session) timeValid(ssl *Conn) bool {
	if s == nil {
		return false
	}
	now := uint64(ssl.ctx.getCurrentTime().Unix())
	if now < s.time {
		return false
	}
	return uint64(s.timeout) > now-s.time
}

func (c *Conn) setSession(session *Session) {
	if c.session == session {
		return
	}
	c.session = session
}

// Client sessions are stored by the context's NewSessionCallback.
func (c *Conn) updateCache() {
	session := c.establishedSession
	if session.sessionType() == sessionNotResumable {
		return
	}
	if c.ctx.NewSessionCallback != nil {
		c.ctx.NewSessionCallback(c, session)
	}
}

// The Naive client uses X.509 certificates and retains the peer chain.
func (s *Session) hasPeerCred() bool {
	return len(s.certs) > 0
}

func (s *Session) Timeout() uint32 { return s.timeout }

func (s *Session) Time() uint64 {
	if s == nil {
		return 0
	}
	return s.time
}

func (s *Session) ShouldBeSingleUse() bool { return s.sslVersion >= TLS13 }
func (s *Session) Get0Cipher() *Cipher     { return s.cipher }

func (s *Session) earlyDataCapable() bool {
	return s.sslVersion >= TLS13 && s.ticketMaxEarlyData != 0
}

func (s *Session) CopyWithoutEarlyData() *Session {
	if !s.earlyDataCapable() {
		return s
	}
	n := s.duplicate(sessionDupAll)
	n.ticketMaxEarlyData = 0
	n.notResumable = s.notResumable
	return n
}

// GetSession follows SSL_get_session. The caller serializes access while
// TCP False Start or QUIC early data may still be in progress.
func (c *Conn) GetSession() *Session {
	if c.establishedSession != nil {
		return c.establishedSession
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

// SetSession retains the session offered for the initial handshake.
func (c *Conn) SetSession(session *Session) {
	if c.initialHandshakeComplete || c.hs == nil || c.hs.state != stateStartConnect {
		panic("SSL_set_session after handshake start")
	}
	c.setSession(session)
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
