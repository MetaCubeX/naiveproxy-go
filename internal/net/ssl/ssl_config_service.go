// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/ssl/ssl_config_service.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"

	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type sslNamedGroupInfo struct {
	groupID      uint16
	sendKeyShare bool
}

var defaultSSLSupportedGroups = [...]sslNamedGroupInfo{
	{bssl.GroupX25519MLKEM768, true},
	{bssl.GroupX25519, true},
	{bssl.GroupP256, false},
	{bssl.GroupP384, false},
}

type sslContextConfig struct {
	versionMin, versionMax uint16
	supportedNamedGroups   []sslNamedGroupInfo
	trustAnchorIDs         []byte
}

func newSSLContextConfig() sslContextConfig {
	return sslContextConfig{
		versionMin:           bssl.TLS12,
		versionMax:           bssl.TLS13,
		supportedNamedGroups: append([]sslNamedGroupInfo(nil), defaultSSLSupportedGroups[:]...),
	}
}

func (cfg sslContextConfig) clone() sslContextConfig {
	cfg.supportedNamedGroups = append([]sslNamedGroupInfo(nil), cfg.supportedNamedGroups...)
	cfg.trustAnchorIDs = bytes.Clone(cfg.trustAnchorIDs)
	return cfg
}

func (cfg *sslContextConfig) getSupportedGroups(keySharesOnly bool) []uint16 {
	groupsOut := make([]uint16, 0, len(cfg.supportedNamedGroups))
	for _, group := range cfg.supportedNamedGroups {
		if !keySharesOnly || group.sendKeyShare {
			groupsOut = append(groupsOut, group.groupID)
		}
	}
	return groupsOut
}

// Naive's compiled kTLSTrustAnchorIDs feature is enabled.
func (cfg *sslContextConfig) ShouldAdvertiseTrustAnchorIDs() bool {
	return len(cfg.trustAnchorIDs) != 0
}

// SelectAllTrustAnchorIDs returns the configured vector by reference.
// The compiled root store has no time-bound override.
func (cfg *sslContextConfig) selectAllTrustAnchorIDs() []byte {
	return cfg.trustAnchorIDs
}

// ConfigService supplies the connection defaults used by both TCP and QUIC.
// getSSLContextConfig returns a private snapshot, as in the by-value
// C++ interface. A Naive client has no configuration change observers.
type ConfigService interface {
	getSSLContextConfig() sslContextConfig
	getEchMode(hostname string) base.EchMode
}
