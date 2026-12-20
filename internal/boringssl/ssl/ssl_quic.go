// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/ssl_lib.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"context"
	"errors"
	"net"
)

// QUICConn supplies BoringSSL's QUIC handshake and recordless TLS entry
// points. The QUIC connection sequence serializes these calls.
type QUICConn struct {
	*connection
	started bool
}

// NewQUICClient binds the shared QUIC method to this SSL's callbacks.
func NewQUICClient(ctx *Context, callbacks QUICMethod) (*QUICConn, *Config, error) {
	c, config, err := newSSL(ctx, callbacks)
	if err != nil {
		return nil, nil, err
	}
	return &QUICConn{connection: c.connection}, config, nil
}

func (cfg *Config) SetQUICTransportParams(params []byte) bool {
	if cfg == nil {
		return false
	}
	cfg.quicTransportParams = bytes.Clone(params)
	return true
}

// Init is the Go lifetime boundary. It checks the callbacks and binds ctx
// exactly once. It does not run SSL_do_handshake or emit a ClientHello.
func (q *QUICConn) Init(ctx context.Context) error {
	if q.started {
		return errors.New("TLS: QUIC handshake already started")
	}
	if q.readErr != nil {
		return q.readErr
	}
	if q.quic == nil {
		return errors.New("TLS: missing QUIC callbacks")
	}
	if q.writeShutdown.Load() != shutdownNone {
		return net.ErrClosed
	}
	q.started = true
	q.hs.ctx = ctx
	return nil
}

// QUICMaxHandshakeFlightLen returns SSL_quic_max_handshake_flight_len for a
// client configured with the proxy's certificate list limit.
func QUICMaxHandshakeFlightLen(level EncryptionLevel) int {
	return quicMaxHandshakeFlightLen(level, MaxCertList)
}

func quicMaxHandshakeFlightLen(level EncryptionLevel, maxCertList int) int {
	const defaultLimit = 16384
	switch level {
	case EncryptionInitial:
		return defaultLimit
	case EncryptionEarlyData:
		return 0
	case EncryptionHandshake:
		if 2*maxCertList > defaultLimit {
			return 2 * maxCertList
		}
		return defaultLimit
	case EncryptionApplication:
		return defaultLimit
	}
	return 0
}

// ProvideQUICData appends bytes at the current read level without driving
// the handshake. The QUIC transport owns errors from this call.
func (q *QUICConn) ProvideQUICData(level EncryptionLevel, data []byte) error {
	if q.readErr != nil {
		return q.readErr
	}
	if !q.started {
		return errors.New("TLS: QUIC handshake not started")
	}
	if q.writeShutdown.Load() != shutdownNone {
		return net.ErrClosed
	}
	if !q.isQUIC() {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	if level != q.readLevel {
		return SSL_R_WRONG_ENCRYPTION_LEVEL_RECEIVED
	}
	newLen := len(q.hsBuf) + len(data)
	if newLen < len(data) || newLen > QUICMaxHandshakeFlightLen(level) {
		return SSL_R_EXCESSIVE_MESSAGE_SIZE
	}
	if !q.appendHandshakeData(data) {
		return ERR_R_INTERNAL_ERROR
	}
	return nil
}

// ProcessQUICPostHandshake processes complete post-handshake messages
// already buffered by ProvideQUICData.
func (q *QUICConn) ProcessQUICPostHandshake() error {
	if !q.isQUIC() || q.InInit() {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	if err := q.checkReadError(); err != nil {
		return err
	}
	if q.writeShutdown.Load() != shutdownNone {
		return net.ErrClosed
	}
	for {
		msg, ok := q.getMessage()
		if !ok {
			return nil
		}
		if err := q.doPostHandshake(msg); err != nil {
			q.setReadError(err)
			return err
		}
		q.nextMessage()
	}
}

// DoHandshake wraps connection.doHandshake with the Go context and the
// connection's terminal error. Pending input, verification and an early-data
// rejection must remain retryable. The QUIC handshaker decides when to resume
// or call ResetEarlyDataReject.
func (q *QUICConn) DoHandshake() error {
	if q.readErr != nil {
		return q.readErr
	}
	if q.writeShutdown.Load() != shutdownNone {
		return net.ErrClosed
	}
	if !q.InInit() {
		return nil
	}
	if !q.started {
		return errors.New("TLS: QUIC handshake not started")
	}
	if err := q.hs.ctx.Err(); err != nil {
		q.setReadError(err)
		return err
	}
	switch err := q.doHandshake(); err {
	case nil, ErrWantRead, ErrWantX509Lookup, ErrWantCertificateVerify, ErrEarlyDataRejected, SSL_R_CONNECTION_TYPE_NOT_SET:
		return err
	default:
		q.setReadError(err)
		return err
	}
}

func (q *QUICConn) PeerTransportParameters() []byte { return bytes.Clone(q.peerParams) }
func (q *QUICConn) ReadLevel() EncryptionLevel      { return q.readLevel }
func (q *QUICConn) WriteLevel() EncryptionLevel     { return q.writeLevel }

func (q *QUICConn) Close() error {
	q.writeShutdown.Store(shutdownError)
	q.hs = nil
	q.hsBuf = nil
	q.config = nil
	q.ctx = nil
	q.NewSession = nil
	return nil
}
