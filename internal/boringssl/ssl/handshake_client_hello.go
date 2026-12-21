// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/handshake_client.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"crypto/rand"
	"errors"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func (h *handshake) getClientDisabled() (authType, keyExchange) {
	// No TLS 1.2 PSK callback is configured.
	return aPSK, kPSK
}

func (h *handshake) writeClientCipherList(out *bs.CBB, typ clientHelloType) bool {
	maskA, maskK := h.getClientDisabled()
	var child bs.CBB
	if !out.AddU16LengthPrefixed(&child) {
		return false
	}

	if h.ssl.ctx.GreaseEnabled && !child.AddU16(h.greaseValue(greaseCipher)) {
		return false
	}

	if h.maxVersion >= TLS13 {
		for _, cipher := range h.config.tls13CipherList.ciphers {
			if !child.AddU16(cipher.ProtocolID()) {
				return false
			}
		}
	}

	if h.minVersion < TLS13 && typ != clientHelloInner {
		anyEnabled := false
		for _, cipher := range h.ssl.getCiphers().ciphers {
			if cipher.algorithmMKey&maskK != 0 || cipher.algorithmAuth&maskA != 0 {
				continue
			}
			if cipher.minVersion() > h.maxVersion || cipher.maxVersion() < h.minVersion {
				continue
			}
			anyEnabled = true
			if !child.AddU16(cipher.ProtocolID()) {
				return false
			}
		}
		if !anyEnabled && h.maxVersion < TLS13 {
			return false
		}
	}

	return out.Flush()
}

func (h *handshake) writeClientHelloWithoutExtensions(body *bs.CBB, typ clientHelloType, emptySessionID bool) bool {
	var sid bs.CBB
	random := h.ssl.clientRandom[:]
	if typ == clientHelloInner {
		random = h.innerClientRandom[:]
	}
	if !body.AddU16(h.clientVersion) ||
		!body.AddBytes(random) ||
		!body.AddU8LengthPrefixed(&sid) {
		return false
	}
	if !h.ssl.initialHandshakeComplete && !emptySessionID && !sid.AddBytes(h.sessionID) {
		return false
	}
	return h.writeClientCipherList(body, typ) && body.AddU8(1) && body.AddU8(0)
}

func (h *handshake) addClientHello() error {
	var cbb, body bs.CBB
	typ := clientHelloUnencrypted
	if h.selectedECHConfig != nil {
		typ = clientHelloOuter
	}
	if !initMessage(&cbb, &body, mtClientHello) || !h.writeClientHelloWithoutExtensions(&body, typ, false) {
		return ERR_R_INTERNAL_ERROR
	}
	if err := h.addClientHelloExtensions(&body, nil, typ); err != nil {
		return err
	}
	var msg []byte
	if !finishMessage(&cbb, &msg) {
		return errors.New("TLS: could not finish TLS message")
	}
	return h.ssl.addMessage(msg)
}

func (h *handshake) shouldOfferEarlyData() earlyDataReason {
	if !h.ssl.EnableEarlyData {
		return earlyDataDisabled
	}
	if h.maxVersion < TLS13 {
		return earlyDataProtocolVersion
	}
	s := h.ssl.session
	if s == nil {
		return earlyDataNoSessionOffered
	}
	if s.version < TLS13 || s.ticketMaxEarlyData == 0 {
		return earlyDataUnsupportedForSession
	}
	if s.earlyALPN != "" {
		if !h.isALPNProtocolAllowed([]byte(s.earlyALPN)) {
			return earlyDataALPNMismatch
		}
		if s.hasApplicationSettings {
			settings, ok := h.getLocalApplicationSettings(s.earlyALPN)
			if !ok || !bytes.Equal(settings, s.localApplicationSettings) {
				return earlyDataALPSMismatch
			}
		}
	}
	return earlyDataAccepted
}

func (h *handshake) doneWritingClientHello() {
	h.echClientOuter = nil
	h.cookie = nil
	h.keyShareBytes = nil
}

func (h *handshake) doStartConnect() (hsWait, error) {
	c := h.ssl
	c.sessionReused = false
	// SSL_set_tlsext_host_name enforces TLSEXT_MAXLEN_host_name.
	if err := h.getVersionRange(); err != nil {
		return hsError, err
	}
	echEnc, err := h.selectECHConfig()
	if err != nil {
		return hsError, err
	}
	h.clientVersion = TLS12
	st := sessionNotResumable
	if s := c.session; s != nil {
		st = s.sessionType()
		if !h.supportsVersion(s.version) ||
			(h.selectedECHConfig != nil && s.version < TLS13) ||
			st == sessionNotResumable ||
			!s.timeValid(uint64(c.ctx.getCurrentTime().Unix())) ||
			c.isQUIC() != s.isQUIC ||
			c.initialHandshakeComplete {
			c.setSession(nil)
			st = sessionNotResumable
		}
	}
	if _, err := rand.Read(c.clientRandom[:]); err != nil {
		return hsError, err
	}
	if h.selectedECHConfig != nil {
		if _, err := rand.Read(h.innerClientRandom[:]); err != nil {
			return hsError, err
		}
	}
	compatibilityMode := h.maxVersion >= TLS13 && !c.isQUIC()
	if st == sessionID {
		h.sessionID = c.session.sessionID
	} else if st == sessionTicket || compatibilityMode {
		h.sessionID = make([]byte, maxSessionIDLength)
		if _, err := rand.Read(h.sessionID); err != nil {
			return hsError, err
		}
	}
	reason := h.shouldOfferEarlyData()
	if reason != earlyDataAccepted {
		c.earlyDataReason = reason
	} else {
		h.earlyDataOffered = true
	}
	h.setupPreSharedKeys()
	if err := h.setupKeyShares(0); err != nil {
		return hsError, err
	}
	if err := h.setupExtensionPermutation(); err != nil {
		return hsError, err
	}
	if err := h.encryptClientHello(echEnc); err != nil {
		return hsError, err
	}
	if err := h.addClientHello(); err != nil {
		return hsError, err
	}
	h.state = stateEnterEarlyData
	return hsFlush, nil
}

func (h *handshake) doEnterEarlyData() (hsWait, error) {
	if !h.earlyDataOffered {
		h.state = stateReadServerHello
		return hsOK, nil
	}
	h.earlySession = h.ssl.session
	h.ssl.version = h.earlySession.version
	h.isEarlyVersion = true
	h.state = stateEarlyReverifyServerCertificate
	return hsOK, nil
}

func (h *handshake) doEarlyReverifyServerCertificate() (hsWait, error) {
	c := h.ssl
	if c.ctx.ReverifyOnResume {
		switch err := h.reverifyPeerCert(false); err {
		case nil:
		case ErrWantCertificateVerify:
			h.state = stateEarlyReverifyServerCertificate
			return hsCertificateVerify, nil
		default:
			return hsError, err
		}
	}
	if err := c.addChangeCipherSpec(); err != nil {
		return hsError, err
	}
	if !h.initEarlyKeySchedule(h.earlySession) || !h.deriveEarlySecret() {
		return hsError, ERR_R_INTERNAL_ERROR
	}
	if err := c.setTrafficKey(EncryptionEarlyData, aead.Seal, h.earlySession, h.earlyTrafficSecret); err != nil {
		return hsError, err
	}
	h.inEarlyData = true
	h.canEarlyWrite = true
	h.state = stateReadServerHello
	return hsEarlyReturn, nil
}
