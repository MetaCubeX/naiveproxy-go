// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/core/no_op_headers_handler.h in NaiveProxy v154.0.8037.49-5.

package hpack

// HpackDecoderAdapter constructs the handler without a HeaderByteListener.
type noOpHeadersHandler struct{}

func (noOpHeadersHandler) OnHeaderBlockStart()             {}
func (noOpHeadersHandler) OnHeader(string, string)         {}
func (noOpHeadersHandler) OnHeaderBlockEnd(uint64, uint64) {}
