// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_session_key.{h,cc} in NaiveProxy v154.0.8037.49-5.

package http

import "github.com/metacubex/naiveproxy-go/internal/net/base"

// SpdySessionKey holds the fields that vary for a single-hop proxy. The
// remaining SpdySessionKey fields are fixed for the entire network session.
type SpdySessionKey struct {
	HostPortPair            base.HostPortPair
	ProxyChain              base.ProxyChain
	NetworkAnonymizationKey base.NetworkAnonymizationKey
}
