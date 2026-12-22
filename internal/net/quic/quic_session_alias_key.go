// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_session_alias_key.h in NaiveProxy v154.0.8037.49-5.

package quic

import "github.com/metacubex/naiveproxy-go/internal/url"

// The resolution destination and the server identity in the session key
// are constructed separately even for a direct connection to a proxy.
type SessionAliasKey struct {
	Destination url.SchemeHostPort
	SessionKey  SessionKey
}
