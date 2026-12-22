// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/frames/quic_connection_close_frame.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import "fmt"

// ConnectionError describes a transport or HTTP/3 close. Keeping the raw
// code allows the caller to distinguish TLS alerts from application failures.
type ConnectionError struct {
	Application bool
	Code        uint64
	internal    QuicErrorCode
	Reason      string
	FrameType   uint64
	Remote      bool
	cause       error
}

// The IETF close frame also carries the local error to stream callbacks.
// Only the transport or application fields are serialized on the wire.
func newConnectionCloseFrame(errorCode QuicErrorCode, ietfError uint64, errorPhrase string, frameType uint64) *ConnectionError {
	frame := &ConnectionError{internal: errorCode, Reason: errorPhrase}
	mapping := quicErrorCodeToTransportErrorCode(errorCode)
	if ietfError != 0 {
		frame.Code = ietfError
	} else {
		frame.Code = mapping.errorCode
	}
	if mapping.isTransportClose {
		frame.FrameType = frameType
		return frame
	}
	frame.Application = true
	frame.FrameType = 0
	return frame
}

// NewConnectionError maps a QUICHE code from an application callback.
func NewConnectionError(code uint32, reason string) *ConnectionError {
	return newConnectionCloseFrame(QuicErrorCode(code), 0, reason, 0)
}

// QUICConnectionCancelled is used when the Chromium session pool is destroyed.
const QUICConnectionCancelled = uint32(qConnectionCancelled)

// QUICProofInvalid is the QUICHE code inspected by QuicSessionAttempt.
const QUICProofInvalid = uint32(qProofInvalid)

const (
	QUICTooManyRTOs        = uint32(qTooManyRTOS)
	QUICNetworkIdleTimeout = uint32(qNetworkIdleTimeout)
)

// InternalCode returns the QUICHE error, before conversion to a wire code.
func (e *ConnectionError) InternalCode() uint32 { return uint32(e.internal) }

func (e *ConnectionError) Error() string {
	who := "local"
	if e.Remote {
		who = "peer"
	}
	layer := "transport"
	if e.Application {
		layer = "application"
	}
	return fmt.Sprintf("quic: %s %s error %#x: %s", who, layer, e.Code, e.Reason)
}

func (e *ConnectionError) Unwrap() error { return e.cause }

func (e *ConnectionError) Timeout() bool {
	switch e.internal {
	case qNetworkIdleTimeout, qSilentIdleTimeout, qHandshakeTimeout:
		return true
	}
	return false
}

func (e *ConnectionError) Temporary() bool { return false }
