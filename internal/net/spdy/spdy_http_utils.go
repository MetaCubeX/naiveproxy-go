// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_http_utils.cc in NaiveProxy v154.0.8037.49-5.

package spdy

import "github.com/metacubex/naiveproxy-go/internal/net/base"

func ConvertRequestPriorityToSpdyPriority(priority base.RequestPriority) uint8 {
	return uint8(base.MaximumPriority - priority + v3HighestPriority)
}
