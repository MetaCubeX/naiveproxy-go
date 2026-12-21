// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func checkDuplicateExtensions(cbs bs.CBS) bool {
	numExtensions := 0
	extensions := cbs
	for extensions.Len() > 0 {
		var typ uint16
		var extension bs.CBS
		if !extensions.GetU16(&typ) || !extensions.GetU16LengthPrefixed(&extension) {
			return false
		}
		numExtensions++
	}
	if numExtensions == 0 {
		return true
	}
	extensionTypes := make([]uint16, numExtensions)
	extensions = cbs
	for i := range extensionTypes {
		var extension bs.CBS
		if !extensions.GetU16(&extensionTypes[i]) || !extensions.GetU16LengthPrefixed(&extension) {
			return false
		}
	}
	sort.Slice(extensionTypes, func(i, j int) bool { return extensionTypes[i] < extensionTypes[j] })
	for i := 1; i < numExtensions; i++ {
		if extensionTypes[i-1] == extensionTypes[i] {
			return false
		}
	}
	return true
}

func parseFlagsExtension(in bs.CBS, outAlert *byte, allowUnknown bool) (uint32, error) {
	var flags bs.CBS
	if !in.GetU8LengthPrefixed(&flags) || in.Len() != 0 || flags.Len() == 0 {
		*outAlert = SSL_AD_DECODE_ERROR
		return 0, fail(*outAlert, SSL_R_DECODE_ERROR)
	}
	if flags.Data()[flags.Len()-1] == 0 {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return 0, fail(*outAlert, SSL_R_DECODE_ERROR)
	}
	if !allowUnknown && flags.Len() > 4 {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return 0, fail(*outAlert, SSL_R_UNEXPECTED_EXTENSION)
	}
	var padded [4]byte
	copy(padded[:], flags.Data())
	return binary.LittleEndian.Uint32(padded[:]), nil
}

func parseFlagsExtensionRequest(in bs.CBS, outAlert *byte) (uint32, error) {
	return parseFlagsExtension(in, outAlert, true)
}

func (h *handshake) parseRenegotiationInfo(outAlert *byte, contents *bs.CBS) error {
	c := h.ssl
	if c.version >= TLS13 {
		if contents != nil {
			*outAlert = SSL_AD_ILLEGAL_PARAMETER
			return illegalParameter("renegotiation_info in TLS 1.3")
		}
		return nil
	}
	if c.initialHandshakeComplete && (contents != nil) != c.secureRenegotiation {
		*outAlert = SSL_AD_HANDSHAKE_FAILURE
		return fail(*outAlert, SSL_R_RENEGOTIATION_MISMATCH)
	}
	if contents == nil {
		if h.ssl.options&SSL_OP_LEGACY_SERVER_CONNECT == 0 {
			*outAlert = SSL_AD_HANDSHAKE_FAILURE
			return fail(*outAlert, SSL_R_UNSAFE_LEGACY_RENEGOTIATION_DISABLED)
		}
		return nil
	}
	var binding, client, server bs.CBS
	if !contents.GetU8LengthPrefixed(&binding) || contents.Len() != 0 {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return fail(*outAlert, SSL_R_RENEGOTIATION_ENCODING_ERR)
	}
	if !binding.GetBytes(&client, len(c.previousClientFinished)) ||
		!binding.GetBytes(&server, len(c.previousServerFinished)) ||
		binding.Len() != 0 {
		*outAlert = SSL_AD_HANDSHAKE_FAILURE
		return fail(*outAlert, SSL_R_RENEGOTIATION_MISMATCH)
	}
	ok := client.MemEqual(c.previousClientFinished) && server.MemEqual(c.previousServerFinished)
	if !ok {
		*outAlert = SSL_AD_HANDSHAKE_FAILURE
		return fail(*outAlert, SSL_R_RENEGOTIATION_MISMATCH)
	}
	c.secureRenegotiation = true
	return nil
}

func isValidTrustAnchorList(ids bs.CBS) bool {
	var id bs.CBS
	for ids.Len() > 0 {
		if !ids.GetU8LengthPrefixed(&id) || id.Len() == 0 {
			return false
		}
	}
	return true
}

func forbidParseServerHello(h *handshake, outAlert *byte, contents *bs.CBS) error {
	if contents != nil {
		*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
		return fail(*outAlert, SSL_R_UNEXPECTED_EXTENSION)
	}
	return nil
}

func (h *handshake) scanServerHelloExtensions(in bs.CBS, outAlert *byte) error {
	if !checkDuplicateExtensions(in) {
		*outAlert = SSL_AD_DECODE_ERROR
		return decodeError("malformed or duplicate extension")
	}
	var alert byte
	var received uint32
	for in.Len() != 0 {
		var typ uint16
		var ext bs.CBS
		if !in.GetU16(&typ) || !in.GetU16LengthPrefixed(&ext) {
			*outAlert = SSL_AD_DECODE_ERROR
			return decodeError("invalid extension list")
		}
		i := extensionFind(typ)
		if i < 0 {
			*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
			return unexpectedExtension(typ)
		}
		extension := &extensions[i]
		if h.extensionsSent&(1<<i) == 0 || extension.parseServerHello == nil {
			*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
			return unexpectedExtension(typ)
		}
		received |= 1 << i
		alert = SSL_AD_DECODE_ERROR
		if err := extension.parseServerHello(h, &alert, &ext); err != nil {
			*outAlert = alert
			return fmt.Errorf("error parsing extension %d: %w: %w", typ, err, SSL_R_ERROR_PARSING_EXTENSION)
		}
	}
	for i := range extensions {
		extension := &extensions[i]
		if received&(1<<i) == 0 && extension.parseServerHello != nil {
			alert = SSL_AD_DECODE_ERROR
			if err := extension.parseServerHello(h, &alert, nil); err != nil {
				*outAlert = alert
				return fmt.Errorf("missing extension %d: %w: %w", extension.value, err, SSL_R_MISSING_EXTENSION)
			}
		}
	}
	return nil
}

func (h *handshake) parseServerHelloExtensions(in bs.CBS) error {
	alert := SSL_AD_DECODE_ERROR
	if err := h.scanServerHelloExtensions(in, &alert); err != nil {
		h.ssl.sendAlert(alertFatal, alert)
		return err
	}
	return h.checkServerHelloExtensions()
}

func (h *handshake) checkServerHelloExtensions() error {
	if h.newSession != nil && h.newSession.hasApplicationSettings {
		if h.ssl.alpn == "" {
			return h.ssl.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_NEGOTIATED_ALPS_WITHOUT_ALPN)
		}
		settings, ok := h.getLocalApplicationSettings(h.ssl.alpn)
		if !ok {
			return h.ssl.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_INVALID_ALPN_PROTOCOL)
		}
		h.newSession.localApplicationSettings = bytes.Clone(settings)
	}
	return nil
}

func (h *handshake) recordHandshakeHashesForChannelID() bool {
	if h.ssl.session != nil {
		return false
	}
	h.newSession.originalHandshakeHash = h.transcript.getHash()
	return h.newSession.originalHandshakeHash != nil
}

func isSCTListValid(contents bs.CBS) bool {
	var list, sct bs.CBS
	if !contents.GetU16LengthPrefixed(&list) || contents.Len() != 0 || list.Len() == 0 {
		return false
	}
	for list.Len() > 0 {
		if !list.GetU16LengthPrefixed(&sct) || sct.Len() == 0 {
			return false
		}
	}
	return true
}
