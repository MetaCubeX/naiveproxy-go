// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_error_codes.h in NaiveProxy v154.0.8037.49-5.

package http

// The visitor reports internal QuicErrorCode values. The transport maps
// them to the appropriate IETF application or transport error code.
type ErrorCode uint32

const (
	NoError                                 ErrorCode = 0
	InternalError                           ErrorCode = 1
	InvalidStreamID                         ErrorCode = 0x11
	HandshakeFailed                         ErrorCode = 0x1c
	InvalidHeadersStreamData                ErrorCode = 0x38
	HTTPDecoderError                        ErrorCode = 0x78
	QpackDecompressionFailed                ErrorCode = 0x7e
	HTTPFrameTooLarge                       ErrorCode = 0x83
	HTTPFrameError                          ErrorCode = 0x84
	HTTPFrameUnexpectedOnSpdyStream         ErrorCode = 0x85
	HTTPFrameUnexpectedOnControlStream      ErrorCode = 0x86
	HTTPInvalidFrameSequenceOnSpdyStream    ErrorCode = 0x97
	HTTPInvalidFrameSequenceOnControlStream ErrorCode = 0x98
	HTTPDuplicateUnidirectionalStream       ErrorCode = 0x99
	HTTPServerInitiatedBidirectionalStream  ErrorCode = 0x9a
	HTTPStreamWrongDirection                ErrorCode = 0x9b
	HTTPClosedCriticalStream                ErrorCode = 0x9c
	HTTPMissingSettingsFrame                ErrorCode = 0x9d
	HTTPDuplicateSettingIdentifier          ErrorCode = 0x9e
	HTTPInvalidMaxPushID                    ErrorCode = 0x9f
	HTTPStreamLimitTooLow                   ErrorCode = 0xa0
	HTTPZeroRTTResumptionSettingsMismatch   ErrorCode = 0xa4
	HTTPZeroRTTRejectionSettingsMismatch    ErrorCode = 0xa5
	HTTPGoAwayInvalidStreamID               ErrorCode = 0xa6
	HTTPGoAwayIDLargerThanPrevious          ErrorCode = 0xa7
	HTTPReceiveSpdySetting                  ErrorCode = 0xa9
	HTTPReceiveSpdyFrame                    ErrorCode = 0xab
	InvalidPriorityUpdate                   ErrorCode = 0xc1
	HTTPReceiveServerPush                   ErrorCode = 0xcd
	HTTPInvalidSettingValue                 ErrorCode = 0xcf
)

// ProtocolError carries the internal QuicErrorCode. The transport converts
// this to the selected QUIC or HTTP/3 connection close frame on the wire.
type ProtocolError struct {
	Code   ErrorCode
	Detail string
}

func (e *ProtocolError) Error() string { return e.Detail }

// These are IETF application codes for STOP_SENDING and RESET_STREAM.
const (
	StreamNoError           uint64 = 0x100
	BadApplicationPayload   uint64 = 0x101
	StreamCreationError     uint64 = 0x103
	HeadersTooLarge         uint64 = 0x107
	StreamRequestRejected   uint64 = 0x10b
	StreamCancelled         uint64 = 0x10c
	StreamRequestIncomplete uint64 = 0x10d
)
