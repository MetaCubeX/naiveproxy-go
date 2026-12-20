// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_http_utils.cc in NaiveProxy v154.0.8037.49-5.

package spdy

func (priority Priority) SpdyPriority() uint8 {
	return uint8(MaximumPriority - priority + v3HighestPriority)
}
