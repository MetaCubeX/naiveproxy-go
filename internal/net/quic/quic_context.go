// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_context.{h,cc} in NaiveProxy v154.0.8037.49-5.

package quic

import (
	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// Params contains the QuicParams used by a direct proxy session.
// The pool snapshots them when the HTTP network session is created.
type Params struct {
	MaxPacketLength             uint64
	AdditionalProxyPacketLength uint64
	OriginsToForceQUICOn        chromium.OrderedSet[url.SchemeHostPort]
	AllowPortMigration          bool
	UseNewALPSCodepoint         bool
	EnableOriginFrame           bool
}

func NewParams() *Params {
	return &Params{
		MaxPacketLength:             core.DefaultMaxPacketSize,
		AdditionalProxyPacketLength: 100,
		AllowPortMigration:          true,
		UseNewALPSCodepoint:         true,
		EnableOriginFrame:           true,
	}
}

// The proxy has no SSL key logger.
func configureQuicCryptoClientConfig(config *core.CryptoClientConfig) {
	if config.TLS != nil {
		ssl.ConfigureCertificateCompression(config.TLS)
	}
}
