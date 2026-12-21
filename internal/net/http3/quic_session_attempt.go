// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_session_attempt.cc in NaiveProxy v154.0.8037.49-5.

package http3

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
	wasAlternativeServiceRecentlyBroken bool

	ctx       context.Context
	callback  func(error)
	nextState sessionAttemptState
	inLoop    bool
	session   *Session
}

func newSessionAttempt(delegate *directJob, endpoint socket.ServiceEndpoint) *sessionAttempt {
	return &sessionAttempt{
		delegate:                            delegate,
		endpoint:                            endpoint,
		wasAlternativeServiceRecentlyBroken: delegate.pool.WasQuicRecentlyBroken(delegate.key.SessionKey),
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
	return a.delegate.pool.createSessionAsync(a.ctx, a.onCreateSessionComplete, a.delegate.key, requireConfirmation, a.endpoint)
}

func (a *sessionAttempt) doCreateSessionComplete(rv error) error {
	if rv != nil {
		chromium.Check(a.session == nil, "unexpected QUIC session on creation failure")
		return rv
	}
	a.nextState = attemptCryptoConnect
	chromium.Check(a.session != nil, "missing QUIC session after creation")
	if a.session.conn.Err() != nil {
		return base.ERR_CONNECTION_CLOSED
	}
	a.session.conn.StartReading()
	if a.session.conn.Err() != nil {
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
	rv = a.session.conn.CryptoConnect(a.ctx, a.onCryptoConnectComplete)
	var err *core.ConnectionError
	if errors.As(a.session.conn.Err(), &err) && err.InternalCode() == core.QUICProofInvalid {
		return base.ERR_QUIC_HANDSHAKE_FAILED
	}
	return rv
}

func (a *sessionAttempt) doConfirmConnection(rv error) error {
	// The host exposes one network. The pool serializes attempts per key
	// and never aliases a different proxy by IP or certificate.
	if rv == nil {
		rv = a.ctx.Err()
	}
	if rv != nil {
		a.resetSession()
		return rv
	}
	if err := a.delegate.pool.activateSession(a.delegate.key, a.session); err != nil {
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
