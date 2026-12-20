// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_session_attempt.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"context"
	"errors"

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

// The direct pool job owns a single attempt. Go blocks its goroutine while
// the host dials or verifies the proof. It does not observe the intermediate
// session_creation_finished_ flag or attach Chromium DNS aliases.
type sessionAttempt struct {
	delegate                            *directJob
	endpoint                            socket.ServiceEndpoint
	wasAlternativeServiceRecentlyBroken bool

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

func (a *sessionAttempt) start(ctx context.Context) error {
	if a.nextState != attemptNone {
		panic("QUIC session attempt already started")
	}
	a.nextState = attemptCreateSession
	return a.doLoop(ctx, nil)
}

func (a *sessionAttempt) doLoop(ctx context.Context, rv error) error {
	if a.inLoop {
		panic("recursive QUIC session attempt")
	}
	if a.nextState == attemptNone {
		panic("QUIC session attempt has no next state")
	}
	if rv == base.ERR_IO_PENDING {
		panic("QUIC session attempt resumed with pending I/O")
	}
	a.inLoop = true
	defer func() { a.inLoop = false }()
	for {
		state := a.nextState
		a.nextState = attemptNone
		switch state {
		case attemptCreateSession:
			rv = a.doCreateSession(ctx)
		case attemptCreateSessionComplete:
			rv = a.doCreateSessionComplete(rv)
		case attemptCryptoConnect:
			rv = a.doCryptoConnect(ctx, rv)
		case attemptConfirmConnection:
			rv = a.doConfirmConnection(ctx, rv)
		default:
			panic("invalid QUIC session attempt state")
		}
		if a.nextState == attemptNone || rv == base.ERR_IO_PENDING {
			return rv
		}
	}
}

func (a *sessionAttempt) doCreateSession(ctx context.Context) error {
	a.nextState = attemptCreateSessionComplete
	// DirectJob resolved the only proxy. No stale DNS result or existing
	// proxy stream can be passed to this direct attempt.
	requireConfirmation := a.wasAlternativeServiceRecentlyBroken
	var rv error
	a.session, rv = a.delegate.pool.createSessionSync(ctx, a.delegate.key, requireConfirmation, a.endpoint)
	return rv
}

func (a *sessionAttempt) doCreateSessionComplete(rv error) error {
	if rv != nil {
		if a.session != nil {
			panic("unexpected QUIC session on creation failure")
		}
		return rv
	}
	a.nextState = attemptCryptoConnect
	if a.session.conn.Err() != nil {
		return base.ERR_CONNECTION_CLOSED
	}
	a.session.conn.StartReading()
	if a.session.conn.Err() != nil {
		return base.ERR_QUIC_PROTOCOL_ERROR
	}
	return nil
}

func (a *sessionAttempt) doCryptoConnect(ctx context.Context, rv error) error {
	if rv != nil {
		a.resetSession()
		return rv
	}
	a.nextState = attemptConfirmConnection
	rv = a.session.conn.CryptoConnect(ctx)
	var err *core.ConnectionError
	if errors.As(a.session.conn.Err(), &err) && err.InternalCode() == core.QUICProofInvalid {
		return base.ERR_QUIC_HANDSHAKE_FAILED
	}
	return rv
}

func (a *sessionAttempt) doConfirmConnection(ctx context.Context, rv error) error {
	// The host exposes one network. The pool serializes attempts per key
	// and never aliases a different proxy by IP or certificate.
	if rv == nil {
		rv = ctx.Err()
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

func (a *sessionAttempt) resetSession() {
	if a.session == nil {
		panic("missing QUIC session")
	}
	// Errors retain the connection details. The Go owner also joins
	// the reader and the application close callback before returning.
	session := a.session
	a.session = nil
	_ = session.Close()
}
