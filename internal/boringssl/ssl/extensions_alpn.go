// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func (h *handshake) extALPNAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	if len(h.config.alpnClientProtoList) == 0 && h.ssl.isQUIC() {
		h.handshakeErr = SSL_R_NO_APPLICATION_PROTOCOL
		return false
	}
	if len(h.config.alpnClientProtoList) == 0 || h.ssl.initialHandshakeComplete {
		return true
	}
	var contents, protoList bs.CBB
	if !out.AddU16(extALPN) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&protoList) ||
		!protoList.AddBytes(h.config.alpnClientProtoList) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extALPNParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		if h.ssl.isQUIC() {
			*outAlert = SSL_AD_NO_APPLICATION_PROTOCOL
			return fail(*outAlert, SSL_R_NO_APPLICATION_PROTOCOL)
		}
		return nil
	}
	var list, protocol bs.CBS
	if !contents.GetU16LengthPrefixed(&list) ||
		contents.Len() != 0 ||
		!list.GetU8LengthPrefixed(&protocol) ||
		protocol.Len() == 0 ||
		list.Len() != 0 {
		return decodeError("invalid ALPN response")
	}
	if !h.isALPNProtocolAllowed(protocol.Data()) {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return fail(*outAlert, SSL_R_INVALID_ALPN_PROTOCOL)
	}
	h.ssl.alpn = string(protocol.Data())
	return nil
}

func isValidALPNList(in []byte) bool {
	var list bs.CBS
	list.Init(in)
	if list.Len() == 0 {
		return false
	}
	for list.Len() > 0 {
		var name bs.CBS
		if !list.GetU8LengthPrefixed(&name) || name.Len() == 0 {
			return false
		}
	}
	return true
}

func (h *handshake) isALPNProtocolAllowed(protocol []byte) bool {
	if len(h.config.alpnClientProtoList) == 0 {
		return false
	}
	return alpnListContainsProtocol(h.config.alpnClientProtoList, protocol)
}

func alpnListContainsProtocol(list, protocol []byte) bool {
	var in, candidate bs.CBS
	in.Init(list)
	for in.Len() > 0 {
		if !in.GetU8LengthPrefixed(&candidate) {
			return false
		}
		if bytes.Equal(candidate.Data(), protocol) {
			return true
		}
	}
	return false
}

func (h *handshake) getLocalApplicationSettings(protocol string) ([]byte, bool) {
	for _, config := range h.config.alpsConfigs {
		if protocol == config.protocol {
			return config.settings, true
		}
	}
	return nil, false
}

func (h *handshake) extALPSAddClientHelloImpl(out *bs.CBB, useNewCodepoint bool) bool {
	if h.maxVersion < TLS13 ||
		len(h.config.alpnClientProtoList) == 0 ||
		len(h.config.alpsConfigs) == 0 ||
		h.ssl.initialHandshakeComplete {
		return true
	}
	if useNewCodepoint != h.config.UseNewALPSCodepoint {
		return true
	}
	typ := extALPSOld
	if h.config.UseNewALPSCodepoint {
		typ = extALPS
	}
	var contents, list, proto bs.CBB
	if !out.AddU16(typ) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&list) {
		return false
	}
	for _, config := range h.config.alpsConfigs {
		if !list.AddU8LengthPrefixed(&proto) || !proto.AddBytes([]byte(config.protocol)) {
			return false
		}
	}
	return out.Flush()
}

func (h *handshake) extALPSAddClientHello(_, out *bs.CBB, _ clientHelloType) bool {
	return h.extALPSAddClientHelloImpl(out, true)
}

func (h *handshake) extALPSAddClientHelloOld(_, out *bs.CBB, _ clientHelloType) bool {
	return h.extALPSAddClientHelloImpl(out, false)
}

func (h *handshake) extALPSParseServerHelloImpl(outAlert *byte, contents *bs.CBS, typ uint16) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version < TLS13 {
		*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
		return unexpectedExtension(typ)
	}
	h.newSession.peerApplicationSettings = bytes.Clone(contents.Data())
	h.newSession.hasApplicationSettings = true
	return nil
}

func (h *handshake) extALPSParseServerHello(outAlert *byte, contents *bs.CBS) error {
	return h.extALPSParseServerHelloImpl(outAlert, contents, extALPS)
}

func (h *handshake) extALPSParseServerHelloOld(outAlert *byte, contents *bs.CBS) error {
	return h.extALPSParseServerHelloImpl(outAlert, contents, extALPSOld)
}
