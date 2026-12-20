// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_error_codes.cc in NaiveProxy v154.0.8037.49-5.

package core

import "fmt"

type quicErrorCode uint32
type resetErrorCode uint32

// quic_error_tables.go contains the cases from QuicErrorCodeToString,
// QuicErrorCodeToTransportErrorCode and the reset-stream converters.
type quicErrorMapping struct {
	isTransportClose bool
	errorCode        uint64
	name             string
}

func quicErrorCodeToString(code quicErrorCode) string {
	if code < quicErrorCode(len(quicErrorMappings)) && quicErrorMappings[code].name != "" {
		return quicErrorMappings[code].name
	}
	return "INVALID_ERROR_CODE"
}

func quicErrorCodeToTransportErrorCode(code quicErrorCode) quicErrorMapping {
	if code < quicErrorCode(len(quicErrorMappings)) && quicErrorMappings[code].name != "" {
		return quicErrorMappings[code]
	}
	return quicErrorMapping{true, 1, "INVALID_ERROR_CODE"}
}

func rstStreamErrorCodeToIETFResetStreamErrorCode(code resetErrorCode) uint64 {
	if code < resetErrorCode(len(quicResetToIETF)) {
		return quicResetToIETF[code]
	}
	return 0x102
}

// QuicResetStreamError preserves both representations. Several internal
// errors share the same IETF code, and unknown peer codes must round-trip.
type resetStreamError struct {
	internal            resetErrorCode
	ietfApplicationCode uint64
}

func resetErrorFromInternal(code resetErrorCode) resetStreamError {
	return resetStreamError{code, rstStreamErrorCodeToIETFResetStreamErrorCode(code)}
}

func resetErrorFromIETF(code uint64) resetStreamError {
	return resetStreamError{ietfResetStreamErrorCodeToRSTStreamErrorCode(code), code}
}

func noResetError() resetStreamError {
	return resetErrorFromInternal(rStreamNoError)
}

func (e resetStreamError) ok() bool {
	return e.internal == rStreamNoError
}

type StreamError struct {
	ID, Code uint64
	Remote   bool
}

func (e *StreamError) Error() string {
	who := "local"
	if e.Remote {
		who = "peer"
	}
	return fmt.Sprintf("quic: %s stream %d reset %#x", who, e.ID, e.Code)
}
