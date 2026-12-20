// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/decoder/hpack_string_decoder_listener.h in NaiveProxy v154.0.8037.49-5.

package hpack

// HpackStringDecoder is instantiated with the name and value listeners
// from hpack_entry_decoder.cc. Both return true from OnStringStart.
type HpackStringDecoderListener interface {
	OnStringStart(huffmanEncoded bool, length uint64) bool
	OnStringData([]byte)
	OnStringEnd()
}
