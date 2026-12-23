// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_session_attempt.cc in NaiveProxy v154.0.8037.49-5.

package quic

import (
	"context"
	"errors"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
)

type sessionAttemptState uint8

const (
	attemptNone sessionAttemptState = iota
	attemptCreateSession
	attemptCreateSessionComplete
	attemptCryptoConnect
	attemptConfirmConnection
)

type sessionAttempt struct {
	delegate                            *directJob
	endpoint                            socket.ServiceEndpoint
	certVerifyFlags                     uint32
	wasAlternativeServiceRecentlyBroken bool

	ctx       context.Context
	callback  func(error)
	nextState sessionAttemptState
	inLoop    bool
	session   *Session
}

func newSessionAttempt(delegate *directJob, endpoint socket.ServiceEndpoint, certVerifyFlags uint32) *sessionAttempt {
	return &sessionAttempt{
		delegate:                            delegate,
		endpoint:                            endpoint,
		certVerifyFlags:                     certVerifyFlags,
		wasAlternativeServiceRecentlyBroken: delegate.pool.wasQuicRecentlyBroken(delegate.key.SessionKey),
	}
}

func (a *sessionAttempt) start(ctx context.Context, done func(error)) error {
	chromium.Check(a.nextState == attemptNone, "QUIC session attempt already started")
	a.ctx = ctx
	a.nextState = attemptCreateSession
	rv := a.doLoop(nil)
	if rv != base.ERR_IO_PENDING {
		return rv
	}
	a.callback = done
	return rv
}

func (a *sessionAttempt) doLoop(rv error) error {
	chromium.Check(!a.inLoop, "recursive QUIC session attempt")
	chromium.Check(a.nextState != attemptNone, "QUIC session attempt has no next state")
	chromium.Check(rv != base.ERR_IO_PENDING, "QUIC session attempt resumed with pending I/O")
	a.inLoop = true
	defer func() { a.inLoop = false }()
	for a.nextState != attemptNone && rv != base.ERR_IO_PENDING {
		state := a.nextState
		a.nextState = attemptNone
		switch state {
		case attemptCreateSession:
			rv = a.doCreateSession()
		case attemptCreateSessionComplete:
			rv = a.doCreateSessionComplete(rv)
		case attemptCryptoConnect:
			rv = a.doCryptoConnect(rv)
		case attemptConfirmConnection:
			rv = a.doConfirmConnection(rv)
		default:
			panic("invalid QUIC session attempt state")
		}
	}
	return rv
}

func (a *sessionAttempt) doCreateSession() error {
	a.nextState = attemptCreateSessionComplete
	// DirectJob has one fresh endpoint and no proxy stream.
	requireConfirmation := a.wasAlternativeServiceRecentlyBroken
	// Use the kAsyncQuicSession branch on all platforms. The host dialer
	// can block and must not run on the network sequence.
	return a.delegate.pool.createSessionAsync(a.ctx, a.onCreateSessionComplete, a.delegate.key, a.certVerifyFlags, requireConfirmation, a.endpoint)
}

func (a *sessionAttempt) doCreateSessionComplete(rv error) error {
	if rv != nil {
		chromium.Check(a.session == nil, "unexpected QUIC session on creation failure")
		return rv
	}
	a.nextState = attemptCryptoConnect
	chromium.Check(a.session != nil, "missing QUIC session after creation")
	if a.session.SpdySession.Err() != nil {
		return base.ERR_CONNECTION_CLOSED
	}
	a.session.StartReading()
	if a.session.SpdySession.Err() != nil {
		return base.ERR_QUIC_PROTOCOL_ERROR
	}
	return nil
}

func (a *sessionAttempt) doCryptoConnect(rv error) error {
	if rv != nil {
		a.resetSession()
		return rv
	}
	a.nextState = attemptConfirmConnection
	rv = a.session.CryptoConnect(a.ctx, a.onCryptoConnectComplete)
	var err *core.ConnectionError
	if errors.As(a.session.SpdySession.Err(), &err) && err.InternalCode() == core.QUICProofInvalid {
		return base.ERR_QUIC_HANDSHAKE_FAILED
	}
	return rv
}

func (a *sessionAttempt) doConfirmConnection(rv error) error {
	// The host exposes one network, so there is no alternate network retry.
	if rv == nil {
		rv = a.ctx.Err()
	}
	if rv != nil {
		a.resetSession()
		return rv
	}
	pool, key := a.delegate.pool, a.delegate.key
	if pool.hasActiveSession(key.SessionKey) {
		existing := pool.findExistingSession(key.SessionKey)
		chromium.Check(existing != nil, "missing active QUIC session")
		a.session.RequestClose(core.QUICConnectionCancelled, "An active session already exists for the session key.")
		a.session = existing
		return nil
	}

	// A proxy has one isolated key. It cannot pool another proxy by IP.
	if err := pool.activateSession(key, a.session); err != nil {
		a.resetSession()
		return err
	}
	return nil
}

func (a *sessionAttempt) onCreateSessionComplete(session *Session, rv error) {
	chromium.Check(a.nextState == attemptCreateSessionComplete, "unexpected QUIC session creation callback")
	if rv == nil {
		a.session = session
	}
	rv = a.doLoop(rv)
	a.maybeInvokeCallback(rv)
}

func (a *sessionAttempt) onCryptoConnectComplete(rv error) {
	// A close before handshake completion can invalidate the session.
	if a.session == nil {
		return
	}
	chromium.Check(a.nextState == attemptConfirmConnection, "unexpected QUIC handshake callback")
	rv = a.doLoop(rv)
	a.maybeInvokeCallback(rv)
}

func (a *sessionAttempt) maybeInvokeCallback(rv error) {
	if rv != base.ERR_IO_PENDING && a.callback != nil {
		callback := a.callback
		a.callback = nil
		callback(rv)
	}
}

func (a *sessionAttempt) resetSession() {
	chromium.Check(a.session != nil, "missing QUIC session")
	session := a.session
	a.session = nil
	session.closeSessionOnError(base.ERR_ABORTED, core.QUICConnectionCancelled)
}
