// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_http_utils.cc in NaiveProxy v154.0.8037.49-5.

package spdy

func (priority Priority) QuicPriority() uint8 { return uint8(Highest - priority) }
