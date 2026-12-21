// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_context.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import "time"

// A proxy always negotiates RFC v1, independent of the public-header parser.
const supportedQuicVersionForProxying = versionRFCv1

const (
	quicSessionMaxRecvWindowSize = 15 * 1024 * 1024
	quicStreamMaxRecvWindowSize  = 6 * 1024 * 1024
	maxUndecryptablePackets      = 100
	idleConnectionTimeout        = 30 * time.Second
	reducedPingTimeout           = pingTimeout // QuicParams::reduced_ping_timeout
)

// InitializeQuicConfig with the proxy's QuicParams. NaiveProxy sets
// additional_proxy_packet_length to zero in BuildURLRequestContext.
func initializeQuicConfig() QuicConfig {
	var config QuicConfig
	config.setDefaults()
	config.setIdleNetworkTimeout(idleConnectionTimeout)
	// kExtendQuicHandshakeTimeout is disabled. QuicParams uses the
	// QuicConfig defaults for both handshake limits and no options.
	config.maxUndecryptablePackets = maxUndecryptablePackets
	config.setInitialSessionFlowControlWindowToSend(quicSessionMaxRecvWindowSize)
	config.setInitialStreamFlowControlWindowToSend(quicStreamMaxRecvWindowSize)
	return config
}
