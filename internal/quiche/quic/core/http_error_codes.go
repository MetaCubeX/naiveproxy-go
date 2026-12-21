// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_error_codes.h in NaiveProxy v154.0.8037.49-5.

package core

// QUICHE error codes used by the Chromium client and interop tests.
const (
	NoError                                 = qNoError
	InvalidStreamID                         = qInvalidStreamID
	HTTPFrameError                          = qHTTPFrameError
	HTTPFrameUnexpectedOnControlStream      = qHTTPFrameUnexpectedOnControlStream
	HTTPInvalidFrameSequenceOnSpdyStream    = qHTTPInvalidFrameSequenceOnSPDYStream
	HTTPInvalidFrameSequenceOnControlStream = qHTTPInvalidFrameSequenceOnControlStream
	HTTPDuplicateUnidirectionalStream       = qHTTPDuplicateUnidirectionalStream
	HTTPClosedCriticalStream                = qHTTPClosedCriticalStream
	HTTPZeroRTTResumptionSettingsMismatch   = qHTTPZeroRTTResumptionSettingsMismatch
	HTTPZeroRTTRejectionSettingsMismatch    = qHTTPZeroRTTRejectionSettingsMismatch
	InvalidPriorityUpdate                   = qInvalidPriorityUpdate
)

// Local resets originate with QUICHE's internal code. The transport
// derives the wire code after the HTTP/3 stream cancels QPACK decoding.
const (
	StreamNoError         = rStreamNoError
	BadApplicationPayload = rBadApplicationPayload
	HeadersTooLarge       = rHeadersTooLarge
	StreamCancelled       = rStreamCancelled
)
