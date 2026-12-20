// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Field-line adapters for quiche/common/http/http_header_block.h.

package common

// HttpHeaderBlock::value_type and HpackEncoder::Representation are both
// pairs of string views. HpackEncoder::Representations keeps their order.
type Header struct{ Name, Value string }
type Headers []Header
