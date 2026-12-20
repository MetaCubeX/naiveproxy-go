// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/decode_status.h in NaiveProxy v154.0.8037.49-5.

package decoder

type DecodeStatus int

const (
	DecodeDone DecodeStatus = iota
	DecodeInProgress
	DecodeError
)
