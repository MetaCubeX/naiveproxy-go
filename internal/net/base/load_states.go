// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/load_states_list.h in NaiveProxy v154.0.8037.49-5.

package base

// Load states exposed by the nested connect jobs.
type LoadState int

const (
	LoadStateIdle                    LoadState = 0
	LoadStateEstablishingProxyTunnel LoadState = 9
	LoadStateResolvingHost           LoadState = 10
	LoadStateConnecting              LoadState = 11
	LoadStateSSLHandshake            LoadState = 12
)
