// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func (h *handshake) extSigAlgsAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	if h.maxVersion < TLS12 {
		return true
	}
	var contents, sigAlgs bs.CBB
	if !out.AddU16(extSignatureAlgorithms) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&sigAlgs) {
		return false
	}
	if h.ssl.ctx.GreaseSigAlgs && !sigAlgs.AddU16(h.greaseValue(greaseSignatureAlgorithm)) {
		return false
	}
	if !h.addVerifySigAlgs(&sigAlgs) || !out.Flush() {
		return false
	}
	return true
}

const statusTypeOCSP = 1

func (h *handshake) extOCSPAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	if !h.config.EnableOCSP {
		return true
	}
	var contents bs.CBB
	if !out.AddU16(extStatusRequest) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU8(statusTypeOCSP) ||
		!contents.AddU16(0) ||
		!contents.AddU16(0) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extOCSPParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version >= TLS13 {
		return decodeError("invalid OCSP response")
	}
	if contents.Len() != 0 || !h.newCipher.usesCertificateAuth() {
		return decodeError("invalid OCSP response")
	}
	h.certificateStatusExpected = true
	return nil
}

func (h *handshake) extSCTAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	if !h.config.EnableSCT {
		return true
	}
	if !out.AddU16(extSCT) || !out.AddU16(0) {
		return false
	}
	return true
}

func (h *handshake) extSCTParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version >= TLS13 {
		*outAlert = SSL_AD_DECODE_ERROR
		return decodeError("invalid SCT list")
	}
	if !isSCTListValid(*contents) {
		*outAlert = SSL_AD_DECODE_ERROR
		return decodeError("invalid SCT list")
	}
	if !h.ssl.sessionReused {
		h.newSession.scts = bytes.Clone(contents.Data())
	}
	return nil
}

func (h *handshake) extServerPaddingAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	if h.config.serverPaddingRequest == nil {
		return true
	}
	var contents bs.CBB
	if !out.AddU16(extServerPadding) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16(*h.config.serverPaddingRequest) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extServerPaddingParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version < TLS13 || h.config.serverPaddingRequest == nil {
		*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
		return unexpectedExtension(extServerPadding)
	}
	if int(*h.config.serverPaddingRequest) != contents.Len() {
		*outAlert = SSL_AD_DECODE_ERROR
		return fail(*outAlert, SSL_R_DECODE_ERROR)
	}
	h.ssl.serverSentRequestedPadding = true
	return nil
}

func (h *handshake) extTrustAnchorsAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	if h.config.RequestedTrustAnchors == nil {
		return true
	}
	var contents, list bs.CBB
	if !out.AddU16(extTrustAnchors) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&list) ||
		!list.AddBytes(h.config.RequestedTrustAnchors) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extTrustAnchorsParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version < TLS13 {
		*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
		return unexpectedExtension(extTrustAnchors)
	}
	var child bs.CBS
	if !contents.GetU16LengthPrefixed(&child) ||
		child.Len() == 0 ||
		!isValidTrustAnchorList(child) ||
		contents.Len() != 0 {
		*outAlert = SSL_AD_DECODE_ERROR
		return fail(*outAlert, SSL_R_DECODE_ERROR)
	}
	h.peerAvailableTrustAnchors = bytes.Clone(child.Data())
	return nil
}

func (h *handshake) certCompressionAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	first := true
	var contents, algs bs.CBB
	for _, alg := range h.ssl.ctx.CertCompression {
		if alg.Decompress == nil {
			continue
		}
		if first && (!out.AddU16(extCertCompression) ||
			!out.AddU16LengthPrefixed(&contents) ||
			!contents.AddU8LengthPrefixed(&algs)) {
			return false
		}
		first = false
		if !algs.AddU16(alg.ID) {
			return false
		}
	}
	return first || out.Flush()
}

func (h *handshake) certCompressionParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	return decodeError("invalid cert_compression response")
}
