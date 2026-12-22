// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of QuicSSLConfig in quiche/quic/core/quic_types.h in NaiveProxy v154.0.8037.49-5.

package crypto

// SSLConfig holds the connection-specific options selected by Chromium.
type SSLConfig struct {
	ECHConfigList           []byte
	ECHGreaseEnabled        bool
	RejectUnusableECHConfig bool
	TrustAnchorIDs          []byte
	ServerPaddingToRequest  *uint16
}
