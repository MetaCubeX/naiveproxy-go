// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"errors"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func (h *handshake) extPSKKeyExchangeModesAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	if h.maxVersion < TLS13 {
		return true
	}
	var contents, modes bs.CBB
	if !out.AddU16(extPSKKeyExchangeModes) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU8LengthPrefixed(&modes) ||
		!modes.AddU8(1) { // SSL_PSK_DHE_KE
		return false
	}
	return out.Flush()
}

func (h *handshake) extEarlyDataAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	if h.ssl.usedHelloRetryRequest {
		return true
	}
	if !h.earlyDataOffered {
		return true
	}
	if !out.AddU16(extEarlyData) || !out.AddU16(0) || !out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extEarlyDataParseServerHello(outAlert *byte, contents *bs.CBS) error {
	c := h.ssl
	if contents == nil {
		if h.earlyDataOffered && !c.usedHelloRetryRequest {
			if c.sessionReused {
				c.earlyDataReason = earlyDataPeerDeclined
			} else {
				c.earlyDataReason = earlyDataSessionNotResumed
			}
		}
		return nil
	}
	if contents.Len() != 0 {
		*outAlert = SSL_AD_DECODE_ERROR
		return decodeError("invalid early_data response")
	}
	if !c.sessionReused {
		*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
		return unexpectedExtension(extEarlyData)
	}
	c.earlyDataReason = earlyDataAccepted
	c.earlyDataAccepted = true
	return nil
}

func (h *handshake) extKeyShareAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	if h.maxVersion < TLS13 {
		return true
	}
	var contents, keyShares bs.CBB
	if !out.AddU16(extKeyShare) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&keyShares) ||
		!keyShares.AddBytes(h.keyShareBytes) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extSupportedVersionsAddClientHello(out, outCompressible *bs.CBB, typ clientHelloType) bool {
	if h.maxVersion <= TLS12 {
		return true
	}
	if h.minVersion >= TLS13 {
		out = outCompressible
	}
	var contents, versions bs.CBB
	if !out.AddU16(extSupportedVersions) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU8LengthPrefixed(&versions) {
		return false
	}
	if h.ssl.ctx.GreaseEnabled && !versions.AddU16(h.greaseValue(greaseVersion)) {
		return false
	}
	var extraMinVersion uint16
	if typ == clientHelloInner {
		extraMinVersion = TLS13
	}
	if !h.addSupportedVersions(&versions, extraMinVersion) || !out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extCookieAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	if len(h.cookie) == 0 {
		return true
	}
	var contents, cookie bs.CBB
	if !out.AddU16(extCookie) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&cookie) ||
		!cookie.AddBytes(h.cookie) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extQUICTransportParamsAddClientHelloImpl(out *bs.CBB, legacy bool) bool {
	c := h.ssl
	if len(h.config.quicTransportParams) == 0 && !c.isQUIC() {
		return true
	}
	if len(h.config.quicTransportParams) == 0 || !c.isQUIC() {
		h.handshakeErr = SSL_R_QUIC_TRANSPORT_PARAMETERS_MISCONFIGURED
		return false
	}
	// The proxy uses the final RFC 9001 codepoint.
	if legacy {
		return true
	}
	var contents bs.CBB
	if !out.AddU16(extQUICTransportParameters) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddBytes(h.config.quicTransportParams) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extQUICTransportParamsAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	return h.extQUICTransportParamsAddClientHelloImpl(out, false)
}

func (h *handshake) extQUICTransportParamsAddClientHelloLegacy(_, out *bs.CBB, _ clientHelloType) bool {
	return h.extQUICTransportParamsAddClientHelloImpl(out, true)
}

func (h *handshake) extQUICTransportParamsParseServerHelloImpl(outAlert *byte, contents *bs.CBS, legacy bool) error {
	if contents == nil {
		if legacy {
			return nil
		}
		if !h.ssl.isQUIC() {
			return nil
		}
		// scanServerHelloExtensions queues SSL_R_MISSING_EXTENSION.
		*outAlert = SSL_AD_MISSING_EXTENSION
		return fail(*outAlert, errors.New("missing QUIC transport parameters"))
	}
	h.ssl.peerParams = bytes.Clone(contents.Data())
	return nil
}

func (h *handshake) extQUICTransportParamsParseServerHello(outAlert *byte, contents *bs.CBS) error {
	return h.extQUICTransportParamsParseServerHelloImpl(outAlert, contents, false)
}

func (h *handshake) extQUICTransportParamsParseServerHelloLegacy(outAlert *byte, contents *bs.CBS) error {
	return h.extQUICTransportParamsParseServerHelloImpl(outAlert, contents, true)
}
