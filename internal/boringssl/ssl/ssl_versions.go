// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/ssl_versions.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"

// Chromium accepts TLS 1.2 and later. Advertise the newest version first.
var methodVersions = [...]uint16{TLS13, TLS12}

func methodSupportsVersion(version uint16) bool {
	for _, v := range methodVersions {
		if version == v {
			return true
		}
	}
	return false
}

func setVersionBound(out *uint16, version uint16) error {
	if !methodSupportsVersion(version) {
		return SSL_R_UNKNOWN_SSL_VERSION
	}
	*out = version
	return nil
}

func setMinVersion(out *uint16, version uint16) error {
	if version == 0 {
		*out = TLS12
		return nil
	}
	return setVersionBound(out, version)
}

func setMaxVersion(out *uint16, version uint16) error {
	if version == 0 {
		*out = TLS13
		return nil
	}
	return setVersionBound(out, version)
}

// Walk the enabled range from the lowest protocol version upwards.
var kProtocolVersions = [...]struct {
	version uint16
	flag    uint32
}{
	{TLS12, SSL_OP_NO_TLSv1_2},
	{TLS13, SSL_OP_NO_TLSv1_3},
}

func (h *handshake) getVersionRange() error {
	options := h.ssl.options
	minVersion, maxVersion := h.config.MinVersion, h.config.MaxVersion
	if !methodSupportsVersion(minVersion) || !methodSupportsVersion(maxVersion) {
		return ERR_R_INTERNAL_ERROR
	}
	if h.ssl.isQUIC() && minVersion < TLS13 {
		minVersion = TLS13
	}
	anyEnabled := false
	for i, protocol := range kProtocolVersions {
		if minVersion > protocol.version {
			continue
		}
		if maxVersion < protocol.version {
			break
		}
		if options&protocol.flag == 0 {
			if !anyEnabled {
				anyEnabled = true
				minVersion = protocol.version
			}
			continue
		}
		if anyEnabled {
			maxVersion = kProtocolVersions[i-1].version
			break
		}
	}
	if !anyEnabled {
		return SSL_R_NO_SUPPORTED_VERSIONS_ENABLED
	}
	h.minVersion, h.maxVersion = minVersion, maxVersion
	return nil
}

// SSL_version reports the predicted version until a 0-RTT rejection has
// been acknowledged. Early data is enabled only on the QUIC sequence.
func (c *Conn) Version() uint16 {
	if c.InEarlyData() {
		return c.hs.earlySession.sslVersion
	}
	if c.version != 0 {
		return c.version
	}
	// The historical API default differs from the initial record version.
	return TLS12
}

func (c *Conn) hasFinalVersion() bool {
	return c.version != 0 && (c.hs == nil || !c.hs.isEarlyVersion)
}

func (h *handshake) supportsVersion(version uint16) bool {
	return methodSupportsVersion(version) && h.minVersion <= version && version <= h.maxVersion
}

func (h *handshake) addSupportedVersions(out *bs.CBB, extraMinVersion uint16) bool {
	for _, version := range methodVersions {
		if h.supportsVersion(version) && version >= extraMinVersion && !out.AddU16(version) {
			return false
		}
	}
	return true
}

func (cfg *Config) SetMinProtoVersion(version uint16) error {
	if cfg == nil {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	return setMinVersion(&cfg.MinVersion, version)
}

func (cfg *Config) SetMaxProtoVersion(version uint16) error {
	if cfg == nil {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	return setMaxVersion(&cfg.MaxVersion, version)
}
