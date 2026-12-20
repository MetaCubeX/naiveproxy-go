// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_network_session.cc and net/tools/naive/naive_proxy_bin.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

const (
	maxBandwidthMBps         = 125
	typicalRTTSecond         = 0.256
	maxBDPMB                 = int(maxBandwidthMBps * typicalRTTSecond)
	typicalWindow            = maxBDPMB * 2 * 1024 * 1024
	sessionMaxRecvWindowSize = typicalWindow * 2
	streamMaxRecvWindowSize  = typicalWindow
)

const (
	spdyStreamMaxRecvWindowSize = 6 * 1024 * 1024
	spdyDisablePush             = 0
	maxHeaderTableSize          = 64 * 1024
	maxHeaderListSize           = 256 * 1024
)

func addDefaultHTTP2Settings(settings wire.SettingsMap) wire.SettingsMap {
	settings[decoder.EnablePush] = spdyDisablePush
	if _, ok := settings[decoder.HeaderTableSize]; !ok {
		settings[decoder.HeaderTableSize] = maxHeaderTableSize
	}
	if _, ok := settings[decoder.InitialWindowSize]; !ok {
		settings[decoder.InitialWindowSize] = spdyStreamMaxRecvWindowSize
	}
	if _, ok := settings[decoder.MaxHeaderListSize]; !ok {
		settings[decoder.MaxHeaderListSize] = maxHeaderListSize
	}
	return settings
}
