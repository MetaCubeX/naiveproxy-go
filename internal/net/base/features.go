// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/features.cc in NaiveProxy v154.0.8037.49-5.

package base

// TLS feature defaults in the pinned build. The library does not install
// field trials or command-line overrides.
const (
	TLSTrustAnchorIDs    = true
	NonMTCTrustAnchorIDs = true

	AddTLSServerHandshakePadding      = false
	AddTLSServerHandshakePaddingBytes = 0
)
