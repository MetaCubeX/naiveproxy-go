// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_error_codes.cc in NaiveProxy v154.0.8037.49-5.

package core

type QuicErrorCode uint32
type RstStreamErrorCode uint32

// quic_error_tables.go contains the cases from QuicErrorCodeToString,
// QuicErrorCodeToTransportErrorCode and the reset-stream converters.
type quicErrorMapping struct {
	isTransportClose bool
	errorCode        uint64
	name             string
}

func quicErrorCodeToString(code QuicErrorCode) string {
	if code < QuicErrorCode(len(quicErrorMappings)) && quicErrorMappings[code].name != "" {
		return quicErrorMappings[code].name
	}
	return "INVALID_ERROR_CODE"
}

func quicErrorCodeToTransportErrorCode(code QuicErrorCode) quicErrorMapping {
	if code < QuicErrorCode(len(quicErrorMappings)) && quicErrorMappings[code].name != "" {
		return quicErrorMappings[code]
	}
	return quicErrorMapping{true, 1, "INVALID_ERROR_CODE"}
}

func rstStreamErrorCodeToIETFResetStreamErrorCode(code RstStreamErrorCode) uint64 {
	if code < RstStreamErrorCode(len(quicResetToIETF)) {
		return quicResetToIETF[code]
	}
	return 0x102
}

// ResetStreamError preserves both representations. Several internal
// errors share the same IETF code, and unknown peer codes must round-trip.
type ResetStreamError struct {
	internal            RstStreamErrorCode
	ietfApplicationCode uint64
}

func resetErrorFromInternal(code RstStreamErrorCode) ResetStreamError {
	return ResetStreamError{code, rstStreamErrorCodeToIETFResetStreamErrorCode(code)}
}

func resetErrorFromIETF(code uint64) ResetStreamError {
	return ResetStreamError{ietfResetStreamErrorCodeToRSTStreamErrorCode(code), code}
}

func noResetError() ResetStreamError {
	return resetErrorFromInternal(rStreamNoError)
}

func (e ResetStreamError) InternalCode() RstStreamErrorCode { return e.internal }

func (e ResetStreamError) ok() bool {
	return e.internal == rStreamNoError
}
