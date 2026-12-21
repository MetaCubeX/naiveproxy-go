// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func (h *handshake) extSNIAddClientHello(out, _ *bs.CBB, typ clientHelloType) bool {
	var hostname []byte
	if typ == clientHelloOuter {
		hostname = h.selectedECHConfig.publicName
	} else {
		if h.ssl.hostname == "" {
			return true
		}
		hostname = []byte(h.ssl.hostname)
	}
	var contents, serverNameList, name bs.CBB
	if !out.AddU16(extServerName) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&serverNameList) ||
		!serverNameList.AddU8(0) ||
		!serverNameList.AddU16LengthPrefixed(&name) ||
		!name.AddBytes(hostname) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extSNIParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil || contents.Len() == 0 {
		return nil
	}
	return decodeError("invalid SNI response")
}

func (h *handshake) extECHAddClientHello(out, _ *bs.CBB, typ clientHelloType) bool {
	if typ == clientHelloInner {
		return out.AddU16(extECH) && out.AddU16(1) && out.AddU8(echClientInner)
	}
	if len(h.echClientOuter) == 0 {
		return true
	}
	var echBody bs.CBB
	if !out.AddU16(extECH) ||
		!out.AddU16LengthPrefixed(&echBody) ||
		!echBody.AddU8(echClientOuter) ||
		!echBody.AddBytes(h.echClientOuter) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extECHParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version < TLS13 || h.ssl.echStatus == echAccepted {
		*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
		return unexpectedExtension(extECH)
	}
	if valid, err := isValidECHConfigList(*contents); !valid {
		*outAlert = SSL_AD_DECODE_ERROR
		if err != nil {
			return fail(*outAlert, err)
		}
		return decodeError("invalid ECH retry configs")
	}
	if h.ssl.echStatus == echRejected {
		h.echRetryConfigs = bytes.Clone(contents.Data())
	}
	return nil
}

func (h *handshake) extRIAddClientHello(out, _ *bs.CBB, typ clientHelloType) bool {
	if h.minVersion >= TLS13 || typ == clientHelloInner {
		return true
	}
	var contents, prevFinished bs.CBB
	if !out.AddU16(extRenegotiate) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU8LengthPrefixed(&prevFinished) ||
		!prevFinished.AddBytes(h.ssl.previousClientFinished) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extEMSAddClientHello(out, _ *bs.CBB, typ clientHelloType) bool {
	if h.minVersion >= TLS13 || typ == clientHelloInner {
		return true
	}
	if !out.AddU16(extExtendedMasterSecret) || !out.AddU16(0) {
		return false
	}
	return true
}

func (h *handshake) extEMSParseServerHello(outAlert *byte, contents *bs.CBS) error {
	c := h.ssl
	if contents != nil {
		if c.version >= TLS13 || contents.Len() != 0 {
			return decodeError("invalid extended master secret extension")
		}
		h.extendedMasterSecret = true
	}
	if c.established != nil && h.extendedMasterSecret != c.established.extendedMasterSecret {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return fail(*outAlert, SSL_R_RENEGOTIATION_EMS_MISMATCH)
	}
	return nil
}

func (h *handshake) extTicketAddClientHello(out, _ *bs.CBB, typ clientHelloType) bool {
	c := h.ssl
	if h.minVersion >= TLS13 || typ == clientHelloInner {
		return true
	}
	var ticket []byte
	if !c.initialHandshakeComplete && c.session != nil && c.session.sessionType() == sessionTicket {
		ticket = c.session.ticket
	}
	var ticketCBB bs.CBB
	if !out.AddU16(extSessionTicket) ||
		!out.AddU16LengthPrefixed(&ticketCBB) ||
		!ticketCBB.AddBytes(ticket) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extTicketParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version >= TLS13 {
		return decodeError("invalid session ticket extension")
	}
	if contents.Len() != 0 {
		return decodeError("invalid session ticket extension")
	}
	h.ticketExpected = true
	return nil
}

func (h *handshake) extSupportedGroupsAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	var contents, groups bs.CBB
	if !out.AddU16(extSupportedGroups) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&groups) {
		return false
	}
	if h.ssl.ctx.GreaseEnabled && !groups.AddU16(h.greaseValue(greaseGroup)) {
		return false
	}
	for _, group := range h.config.Groups {
		if isPostQuantumGroup(group) && h.maxVersion < TLS13 {
			continue
		}
		if !groups.AddU16(group) {
			return false
		}
	}
	return out.Flush()
}

func (h *handshake) extSupportedGroupsParseServerHello(outAlert *byte, contents *bs.CBS) error {
	// As in ext_supported_groups_parse_serverhello, ignore the server's hint.
	return nil
}

func extECPointAddExtension(out *bs.CBB) bool {
	var contents, formats bs.CBB
	if !out.AddU16(extECPointFormats) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU8LengthPrefixed(&formats) ||
		!formats.AddU8(0) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extECPointAddClientHello(out, _ *bs.CBB, typ clientHelloType) bool {
	if h.minVersion >= TLS13 || typ == clientHelloInner {
		return true
	}
	return extECPointAddExtension(out)
}

func (h *handshake) extECPointParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version >= TLS13 {
		return decodeError("invalid EC point format list")
	}
	var formats bs.CBS
	if !contents.GetU8LengthPrefixed(&formats) || contents.Len() != 0 {
		return decodeError("invalid EC point format list")
	}
	if bytes.IndexByte(formats.Data(), 0) < 0 {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return illegalParameter("missing uncompressed point format")
	}
	return nil
}
