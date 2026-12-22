// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/ssl/ssl_config_service.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"math"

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

// ContextConfig is the SSLContextConfig snapshot returned by ConfigService.
type ContextConfig struct {
	versionMin, versionMax uint16
	supportedNamedGroups   []sslNamedGroupInfo
	trustAnchorIDs         []byte
}

func newSSLContextConfig() ContextConfig {
	return ContextConfig{
		versionMin:           bssl.TLS12,
		versionMax:           bssl.TLS13,
		supportedNamedGroups: append([]sslNamedGroupInfo(nil), defaultSSLSupportedGroups[:]...),
	}
}

func (cfg ContextConfig) clone() ContextConfig {
	cfg.supportedNamedGroups = append([]sslNamedGroupInfo(nil), cfg.supportedNamedGroups...)
	cfg.trustAnchorIDs = bytes.Clone(cfg.trustAnchorIDs)
	return cfg
}

func (cfg ContextConfig) GetSupportedGroups(keySharesOnly bool) []uint16 {
	groupsOut := make([]uint16, 0, len(cfg.supportedNamedGroups))
	for _, group := range cfg.supportedNamedGroups {
		if !keySharesOnly || group.sendKeyShare {
			groupsOut = append(groupsOut, group.groupID)
		}
	}
	return groupsOut
}

func (cfg *ContextConfig) RequestServerPadding() *uint16 {
	if !base.AddTLSServerHandshakePadding {
		return nil
	}
	n := base.AddTLSServerHandshakePaddingBytes
	if n < 0 {
		n = 0
	} else if n > math.MaxUint16 {
		n = math.MaxUint16
	}
	size := uint16(n)
	return &size
}

func (cfg *ContextConfig) ShouldAdvertiseTrustAnchorIDs() bool {
	if !base.TLSTrustAnchorIDs {
		return false
	}
	return len(cfg.trustAnchorIDs) != 0
}

// SelectAllTrustAnchorIDs returns the configured vector by reference.
// Callers retaining it beyond this snapshot must copy it.
// The compiled root store has no time-bound override.
func (cfg *ContextConfig) SelectAllTrustAnchorIDs() []byte {
	return cfg.trustAnchorIDs
}

// ConfigService supplies the connection defaults used by both TCP and QUIC.
// GetSSLContextConfig returns a private snapshot, as in the by-value
// C++ interface. A Naive client has no configuration change observers.
type ConfigService interface {
	GetSSLContextConfig() ContextConfig
	GetEchMode(hostname string) base.EchMode
}
