// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

type tlsExtension struct {
	value uint16
	// The second output holds extensions shared with ClientHelloOuter.
	// Outside ClientHelloInner both outputs point to the same CBB.
	addClientHello   func(*handshake, *bs.CBB, *bs.CBB, clientHelloType) bool
	parseServerHello func(*handshake, *byte, *bs.CBS) error
}

// kExtensions. The outbound has no NPN, Channel ID, DTLS-SRTP, PAKE, raw
// public key or client CA configuration. Their slots still
// participate in the permutation and the last-extension padding decision.
var extensions = [...]tlsExtension{
	{extServerName, (*handshake).extSNIAddClientHello, (*handshake).extSNIParseServerHello},
	{extECH, (*handshake).extECHAddClientHello, (*handshake).extECHParseServerHello},
	{extExtendedMasterSecret, (*handshake).extEMSAddClientHello, (*handshake).extEMSParseServerHello},
	{extRenegotiate, (*handshake).extRIAddClientHello, (*handshake).parseRenegotiationInfo},
	{extSupportedGroups, (*handshake).extSupportedGroupsAddClientHello, (*handshake).extSupportedGroupsParseServerHello},
	{extECPointFormats, (*handshake).extECPointAddClientHello, (*handshake).extECPointParseServerHello},
	{extSessionTicket, (*handshake).extTicketAddClientHello, (*handshake).extTicketParseServerHello},
	{extALPN, (*handshake).extALPNAddClientHello, (*handshake).extALPNParseServerHello},
	{extStatusRequest, (*handshake).extOCSPAddClientHello, (*handshake).extOCSPParseServerHello},
	{extSignatureAlgorithms, (*handshake).extSigAlgsAddClientHello, forbidParseServerHello},
	{extNextProtoNeg, nil, nil},
	{extSCT, (*handshake).extSCTAddClientHello, (*handshake).extSCTParseServerHello},
	{extChannelID, nil, nil},
	{extSRTP, nil, nil},
	{extKeyShare, (*handshake).extKeyShareAddClientHello, forbidParseServerHello},
	{extPSKKeyExchangeModes, (*handshake).extPSKKeyExchangeModesAddClientHello, forbidParseServerHello},
	{extEarlyData, (*handshake).extEarlyDataAddClientHello, (*handshake).extEarlyDataParseServerHello},
	{extSupportedVersions, (*handshake).extSupportedVersionsAddClientHello, forbidParseServerHello},
	{extCookie, (*handshake).extCookieAddClientHello, forbidParseServerHello},
	{extQUICTransportParameters, (*handshake).extQUICTransportParamsAddClientHello, (*handshake).extQUICTransportParamsParseServerHello},
	{extQUICTransportParametersLegacy, (*handshake).extQUICTransportParamsAddClientHelloLegacy, (*handshake).extQUICTransportParamsParseServerHelloLegacy},
	{extCertCompression, (*handshake).certCompressionAddClientHello, (*handshake).certCompressionParseServerHello},
	{extDelegatedCredential, nil, forbidParseServerHello},
	{extALPS, (*handshake).extALPSAddClientHello, (*handshake).extALPSParseServerHello},
	{extALPSOld, (*handshake).extALPSAddClientHelloOld, (*handshake).extALPSParseServerHelloOld},
	{extCertificateAuthorities, nil, forbidParseServerHello},
	{extPAKE, nil, forbidParseServerHello},
	{extTrustAnchors, (*handshake).extTrustAnchorsAddClientHello, (*handshake).extTrustAnchorsParseServerHello},
	{extClientCertType, nil, nil},
	{extServerCertType, nil, nil},
	{extServerPadding, (*handshake).extServerPaddingAddClientHello, (*handshake).extServerPaddingParseServerHello},
}

// The sent and received masks use one bit per registry entry.
const _ uint32 = (1 << len(extensions)) - 1

func (h *handshake) setupExtensionPermutation() error {
	if !h.config.PermuteExtensions {
		return nil
	}
	var seeds [4 * (len(extensions) - 1)]byte
	if _, err := rand.Read(seeds[:]); err != nil {
		return err
	}
	p := make([]uint8, len(extensions))
	for i := range p {
		p[i] = uint8(i)
	}
	for i := len(p) - 1; i > 0; i-- {
		j := int(binary.LittleEndian.Uint32(seeds[(i-1)*4:]) % uint32(i+1))
		p[i], p[j] = p[j], p[i]
	}
	h.extensionPermutation = p
	return nil
}

func extensionFind(typ uint16) int {
	for i := range extensions {
		if extensions[i].value == typ {
			return i
		}
	}
	return -1
}

func addPaddingExtension(out *bs.CBB, typ uint16, n int) bool {
	var child bs.CBB
	if !out.AddU16(typ) || !out.AddU16LengthPrefixed(&child) || !child.AddZeros(n) {
		return false
	}
	return out.Flush()
}

func (h *handshake) addClientHelloExtensionsInner(out, outEncoded *bs.CBB) error {
	// Construct the real and encoded forms together. Only a contiguous
	// block of extensions can be replaced with ech_outer_extensions.
	var compressed, outerExtensions, exts, extsEncoded bs.CBB
	if !out.AddU16LengthPrefixed(&exts) || !outEncoded.AddU16LengthPrefixed(&extsEncoded) ||
		!compressed.Init(64) || !outerExtensions.Init(64) {
		return ERR_R_INTERNAL_ERROR
	}
	h.innerExtensionsSent = 0
	if h.ssl.ctx.GreaseEnabled {
		greaseExt := h.greaseValue(greaseExtension1)
		if !addPaddingExtension(&compressed, greaseExt, 0) || !outerExtensions.AddU16(greaseExt) {
			return ERR_R_INTERNAL_ERROR
		}
	}
	for unpermuted := range extensions {
		i := unpermuted
		if h.extensionPermutation != nil {
			i = int(h.extensionPermutation[i])
		}
		before, compressedBefore := exts.Len(), compressed.Len()
		extension := &extensions[i]
		if extension.addClientHello != nil && !extension.addClientHello(h, &exts, &compressed, clientHelloInner) {
			return errors.Join(h.handshakeErr, fmt.Errorf("%w: extension %d", SSL_R_ERROR_ADDING_EXTENSION, extension.value))
		}
		written, writtenCompressed := exts.Len()-before, compressed.Len()-compressedBefore
		if written != 0 || writtenCompressed != 0 {
			h.innerExtensionsSent |= 1 << i
		}
		if writtenCompressed != 0 && !outerExtensions.AddU16(extension.value) {
			return ERR_R_INTERNAL_ERROR
		}
	}
	if h.ssl.ctx.GreaseEnabled {
		greaseExt := h.greaseValue(greaseExtension2)
		if !addPaddingExtension(&compressed, greaseExt, 1) || !outerExtensions.AddU16(greaseExt) {
			return ERR_R_INTERNAL_ERROR
		}
	}
	if !extsEncoded.AddBytes(exts.Data()) {
		return ERR_R_INTERNAL_ERROR
	}
	if compressed.Len() != 0 {
		var extension, child bs.CBB
		if !exts.AddBytes(compressed.Data()) ||
			!extsEncoded.AddU16(extECHOuterExtensions) ||
			!extsEncoded.AddU16LengthPrefixed(&extension) ||
			!extension.AddU8LengthPrefixed(&child) ||
			!child.AddBytes(outerExtensions.Data()) ||
			!extsEncoded.Flush() {
			return ERR_R_INTERNAL_ERROR
		}
	}

	// PSK is last in both forms. Compute the binders over the real one.
	var pskLen int
	if err := h.addPreSharedKey(out, &exts, &pskLen, clientHelloInner); err != nil {
		return err
	}
	psk := out.Data()[out.Len()-pskLen:]
	if !extsEncoded.AddBytes(psk) || !outEncoded.Flush() {
		return ERR_R_INTERNAL_ERROR
	}
	return nil
}

func (h *handshake) addClientHelloExtensions(out, outEncoded *bs.CBB, typ clientHelloType) error {
	if typ == clientHelloInner {
		return h.addClientHelloExtensionsInner(out, outEncoded)
	}
	var exts bs.CBB
	if !out.AddU16LengthPrefixed(&exts) {
		return ERR_R_INTERNAL_ERROR
	}
	h.extensionsSent = 0
	if h.ssl.ctx.GreaseEnabled && !addPaddingExtension(&exts, h.greaseValue(greaseExtension1), 0) {
		return ERR_R_INTERNAL_ERROR
	}
	lastWasEmpty := false
	for unpermuted := range extensions {
		i := unpermuted
		if h.extensionPermutation != nil {
			i = int(h.extensionPermutation[i])
		}
		before := exts.Len()
		extension := &extensions[i]
		if extension.addClientHello != nil && !extension.addClientHello(h, &exts, &exts, typ) {
			return errors.Join(h.handshakeErr, fmt.Errorf("%w: extension %d", SSL_R_ERROR_ADDING_EXTENSION, extension.value))
		}
		written := exts.Len() - before
		if written != 0 {
			h.extensionsSent |= 1 << i
		}
		lastWasEmpty = written == 4
	}
	if h.ssl.ctx.GreaseEnabled {
		if !addPaddingExtension(&exts, h.greaseValue(greaseExtension2), 1) {
			return ERR_R_INTERNAL_ERROR
		}
		lastWasEmpty = false
	}
	if !h.shouldOfferPSK(typ) && lastWasEmpty && !h.ssl.isQUIC() && !h.ssl.usedHelloRetryRequest {
		if !addPaddingExtension(&exts, extPadding, 1) {
			return ERR_R_INTERNAL_ERROR
		}
	}
	var pskLen int
	return h.addPreSharedKey(out, &exts, &pskLen, typ)
}
