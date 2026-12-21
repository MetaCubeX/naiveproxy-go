// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/ssl_lib.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"errors"
	"net"
)

// SetQUICMethod selects the method copied to each SSL created by NewSSL.
// This client only implements TLS_with_buffers_method, never DTLS.
func (ctx *Context) SetQUICMethod(method QUICMethod) bool {
	ctx.quicMethod = method
	return true
}

func (c *Conn) SetQUICMethod(method QUICMethod) bool {
	c.quicMethod = method
	return true
}

func (cfg *Config) SetQUICTransportParams(params []byte) bool {
	if cfg == nil {
		return false
	}
	cfg.quicTransportParams = bytes.Clone(params)
	return true
}

// QUICMaxHandshakeFlightLen returns SSL_quic_max_handshake_flight_len for a
// client configured with the proxy's certificate list limit.
func QUICMaxHandshakeFlightLen(level EncryptionLevel) int {
	const defaultLimit = 16384
	switch level {
	case EncryptionInitial:
		return defaultLimit
	case EncryptionEarlyData:
		return 0
	case EncryptionHandshake:
		if 2*MaxCertList > defaultLimit {
			return 2 * MaxCertList
		}
		return defaultLimit
	case EncryptionApplication:
		return defaultLimit
	}
	return 0
}

// ProvideQUICData appends bytes at the current read level without driving
// the handshake. The QUIC transport owns errors from this call.
func (q *Conn) ProvideQUICData(level EncryptionLevel, data []byte) error {
	if q.quicClosed {
		return net.ErrClosed
	}
	if !q.isQUIC() {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	if !q.quicStarted {
		return errors.New("TLS: QUIC handshake not started")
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
func (q *Conn) ProcessQUICPostHandshake() error {
	if q.quicClosed {
		return net.ErrClosed
	}
	if !q.isQUIC() || q.InInit() {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	if err := q.checkReadError(); err != nil {
		return err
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

func (q *Conn) PeerTransportParameters() []byte { return bytes.Clone(q.peerParams) }
func (q *Conn) ReadLevel() EncryptionLevel      { return q.readLevel }
func (q *Conn) WriteLevel() EncryptionLevel     { return q.writeLevel }
