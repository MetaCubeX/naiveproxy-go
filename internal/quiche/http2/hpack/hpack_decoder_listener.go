// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/decoder/hpack_decoder_listener.h in NaiveProxy v154.0.8037.49-5.

package hpack

type HpackDecoderListener interface {
	OnHeaderListStart()
	OnHeader(name, value string)
	OnHeaderListEnd()
	OnHeaderErrorDetected(message string)
}
