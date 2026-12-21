// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/tls13_client.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"crypto/subtle"
	"errors"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
)

var tls13Zeroes [digest.MaxMDSize]byte

func (h *handshake) closeEarlyData(level EncryptionLevel) error {
	c := h.ssl
	h.canEarlyWrite = false
	if c.isQUIC() {
		if c.writeLevel != level {
			return internalError("wrong level after early data")
		}
		return nil
	}
	if level == EncryptionInitial {
		return c.setWriteState(EncryptionInitial, aeadContext{}, nil)
	}
	return c.setTrafficKey(EncryptionHandshake, aead.Seal, h.newSession, h.clientHandshakeSecret)
}

func (h *handshake) parseServerHelloTLS13(outAlert *byte, msg message) (parsedServerHello, error) {
	serverHello, err := parseServerHello(outAlert, msg)
	if err != nil {
		return serverHello, err
	}
	if serverHello.legacyVersion != TLS12 ||
		serverHello.compressionMethod != 0 ||
		!serverHello.sessionID.MemEqual(h.sessionID) ||
		serverHello.extensions.Len() == 0 {
		*outAlert = SSL_AD_DECODE_ERROR
		return serverHello, fail(*outAlert, SSL_R_DECODE_ERROR)
	}
	return serverHello, nil
}

func isHelloRetryRequest(serverHello parsedServerHello) bool {
	return serverHello.random.MemEqual(helloRetryRequest[:])
}

func (h *handshake) checkECHConfirmation(outAlert *byte, serverHello parsedServerHello) (bool, error) {
	isHRR := isHelloRetryRequest(serverHello)
	var offset int
	if isHRR {
		ech := newSSLExtension(extECH, true)
		if err := parseExtensions(serverHello.extensions, outAlert, []*sslExtension{&ech}, true); err != nil {
			return false, err
		}
		if !ech.present {
			return false, nil
		}
		if ech.data.Len() != echConfirmationSignalLen {
			*outAlert = SSL_AD_DECODE_ERROR
			return false, fail(*outAlert, SSL_R_DECODE_ERROR)
		}
		offset = len(serverHello.raw) - serverHello.extensions.Len() + ech.offset
	} else {
		offset = echConfirmationSignalHelloOffset()
	}
	if h.selectedECHConfig == nil {
		return false, nil
	}
	expected := echAcceptConfirmation(h.innerClientRandom[:], &h.innerTranscript, isHRR, serverHello.raw, offset)
	if expected == nil {
		*outAlert = SSL_AD_INTERNAL_ERROR
		return false, ERR_R_INTERNAL_ERROR
	}
	return subtle.ConstantTimeCompare(serverHello.raw[offset:offset+echConfirmationSignalLen], expected) == 1, nil
}

func (h *handshake) doReadHelloRetryRequest() (hsWait, error) {
	c := h.ssl
	msg, ok := c.getMessage()
	if !ok {
		return hsReadMessage, nil
	}

	if !h.earlyDataOffered {
		if err := c.addChangeCipherSpec(); err != nil {
			return hsError, err
		}
	}

	alert := SSL_AD_DECODE_ERROR
	serverHello, err := h.parseServerHelloTLS13(&alert, msg)
	if err != nil {
		c.sendAlert(alertFatal, alert)
		return hsError, err
	}

	cipher := GetCipherByValue(serverHello.cipherSuite)
	if cipher == nil || cipher.minVersion() > c.version || cipher.maxVersion() < c.version ||
		!h.config.tls13CipherList.contains(serverHello.cipherSuite) {
		return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_WRONG_CIPHER_RETURNED)
	}
	h.newCipher = cipher

	isHRR := isHelloRetryRequest(serverHello)
	if !h.transcript.initHash(h.newCipher) || (isHRR && !h.transcript.updateForHelloRetryRequest()) {
		return hsError, ERR_R_INTERNAL_ERROR
	}

	if h.selectedECHConfig != nil {
		if !h.innerTranscript.initHash(h.newCipher) || (isHRR && !h.innerTranscript.updateForHelloRetryRequest()) {
			return hsError, ERR_R_INTERNAL_ERROR
		}
	}
	accepted, err := h.checkECHConfirmation(&alert, serverHello)
	if err != nil {
		c.sendAlert(alertFatal, alert)
		return hsError, err
	}
	if h.selectedECHConfig != nil {
		if accepted {
			c.echStatus = echAccepted
		} else {
			c.echStatus = echRejected
		}
	}

	if !isHRR {
		h.state13 = state13ReadServerHello
		return hsOK, nil
	}

	cookie := newSSLExtension(extCookie, true)
	keyShare := newSSLExtension(extKeyShare, true)
	supportedVersions := newSSLExtension(extSupportedVersions, true)
	echUnused := newSSLExtension(extECH, h.selectedECHConfig != nil || h.config.EnableECHGrease)
	if err := parseExtensions(serverHello.extensions, &alert, []*sslExtension{&cookie, &keyShare, &supportedVersions, &echUnused}, false); err != nil {
		c.sendAlert(alertFatal, alert)
		return hsError, err
	}

	if !cookie.present && !keyShare.present {
		return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_EMPTY_HELLO_RETRY_REQUEST)
	}

	if cookie.present {
		var cookieValue bs.CBS
		if !cookie.data.GetU16LengthPrefixed(&cookieValue) || cookieValue.Len() == 0 || cookie.data.Len() != 0 {
			return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
		}
		h.cookie = bytes.Clone(cookieValue.Data())
	}

	if keyShare.present {
		var groupID uint16
		if !keyShare.data.GetU16(&groupID) || keyShare.data.Len() != 0 {
			return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
		}
		if !h.checkGroupID(groupID) {
			return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_WRONG_CURVE)
		}
		for _, hsKeyShare := range h.keyShares {
			if hsKeyShare.groupID() == groupID {
				return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_WRONG_CURVE)
			}
		}
		if err := h.setupKeyShares(groupID); err != nil {
			return hsError, err
		}
	}

	if !h.hashMessage(msg) {
		return hsError, ERR_R_INTERNAL_ERROR
	}
	if c.echStatus == echAccepted && !h.innerTranscript.update(msg.raw) {
		return hsError, ERR_R_INTERNAL_ERROR
	}

	cipherMD := cipher.HandshakeDigest()
	remainingPSKs := h.preSharedKeys[:0]
	for _, psk := range h.preSharedKeys {
		if psk.digest() == cipherMD {
			remainingPSKs = append(remainingPSKs, psk)
		}
	}
	h.preSharedKeys = remainingPSKs

	if c.hasUnprocessedHandshakeData() {
		return hsError, c.sendFatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_EXCESS_HANDSHAKE_DATA)
	}

	c.nextMessage()
	c.usedHelloRetryRequest = true
	h.state13 = state13SendSecondClientHello

	if h.inEarlyData {
		c.earlyDataReason = earlyDataHelloRetryRequest
		if err := h.closeEarlyData(EncryptionInitial); err != nil {
			return hsError, err
		}
		return hsEarlyDataRejected, nil
	}
	return hsOK, nil
}

func (h *handshake) doSendSecondClientHello() (hsWait, error) {
	if h.ssl.echStatus == echAccepted {
		if err := h.encryptClientHello(nil); err != nil {
			return hsError, err
		}
	}
	if err := h.addClientHello(); err != nil {
		return hsError, err
	}
	h.doneWritingClientHello()
	h.state13 = state13ReadServerHello
	return hsFlush, nil
}

func (h *handshake) checkSession(outAlert *byte, session *Session) error {
	if session.version != h.ssl.version {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return fail(*outAlert, SSL_R_OLD_SESSION_VERSION_NOT_RETURNED)
	}
	if session.cipher.algorithmPRF != h.newCipher.algorithmPRF {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return fail(*outAlert, SSL_R_OLD_SESSION_PRF_HASH_MISMATCH)
	}
	return nil
}

func (h *handshake) doReadServerHelloTLS13() (hsWait, error) {
	c := h.ssl
	msg, ok := c.getMessage()
	if !ok {
		return hsReadMessage, nil
	}

	alert := SSL_AD_DECODE_ERROR
	serverHello, err := h.parseServerHelloTLS13(&alert, msg)
	if err != nil {
		c.sendAlert(alertFatal, alert)
		return hsError, err
	}

	if isHelloRetryRequest(serverHello) {
		return hsError, c.sendFatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_UNEXPECTED_MESSAGE)
	}

	if h.newCipher.ProtocolID() != serverHello.cipherSuite {
		return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_WRONG_CIPHER_RETURNED)
	}

	if c.echStatus == echAccepted {
		if c.usedHelloRetryRequest {
			accepted, err := h.checkECHConfirmation(&alert, serverHello)
			if err != nil {
				c.sendAlert(alertFatal, alert)
				return hsError, err
			}
			if !accepted {
				return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_INCONSISTENT_ECH_NEGOTIATION)
			}
		}
		h.transcript = h.innerTranscript
		h.innerTranscript = transcript{}
		h.extensionsSent = h.innerExtensionsSent
		c.clientRandom = h.innerClientRandom
	}
	copy(c.serverRandom[:], serverHello.random.Data())
	keyShare := newSSLExtension(extKeyShare, len(h.keyShares) != 0)
	preSharedKey := newSSLExtension(extPreSharedKey, len(h.preSharedKeys) != 0 && c.echStatus != echRejected)
	supportedVersions := newSSLExtension(extSupportedVersions, true)
	if err := parseExtensions(serverHello.extensions, &alert, []*sslExtension{&keyShare, &preSharedKey, &supportedVersions}, false); err != nil {
		c.sendAlert(alertFatal, alert)
		return hsError, err
	}

	var version uint16
	if !supportedVersions.present ||
		!supportedVersions.data.GetU16(&version) ||
		supportedVersions.data.Len() != 0 ||
		version != c.version {
		return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_SECOND_SERVERHELLO_VERSION_MISMATCH)
	}

	if !keyShare.present {
		return hsError, c.sendFatal(SSL_AD_MISSING_EXTENSION, SSL_R_MISSING_KEY_SHARE)
	}

	// doReadHelloRetryRequest initialized this hash from h.newCipher.
	pskSecret := tls13Zeroes[:h.transcript.digestLen()]

	alert = SSL_AD_DECODE_ERROR
	if preSharedKey.present {
		session, err := h.parseServerPreSharedKey(&alert, &preSharedKey.data)
		if err != nil {
			c.sendAlert(alertFatal, alert)
			return hsError, err
		}
		if err := h.checkSession(&alert, session); err != nil {
			c.sendAlert(alertFatal, alert)
			return hsError, err
		}
		pskSecret = session.secret
		c.sessionReused = true
		h.newSession = session.duplicate(sessionDupAuthOnly)
		c.setSession(nil)
		h.newSession.renewTimeout(uint64(c.ctx.getCurrentTime().Unix()), c.ctx.sessionPSKDHETimeout)
	} else {
		h.getNewSession()
	}

	h.newSession.cipher = h.newCipher

	if !h.tls13InitKeySchedule(pskSecret) {
		return hsError, ERR_R_INTERNAL_ERROR
	}

	alert = SSL_AD_DECODE_ERROR
	sharedSecret, err := h.parseServerKeyShare(&alert, &keyShare.data)
	if err != nil {
		c.sendAlert(alertFatal, alert)
		return hsError, err
	}

	if !h.advanceKeySchedule(sharedSecret) || !h.hashMessage(msg) || !h.deriveHandshakeSecrets() {
		return hsError, ERR_R_INTERNAL_ERROR
	}

	if !h.inEarlyData || c.isQUIC() {
		if err := c.setTrafficKey(EncryptionHandshake, aead.Seal, h.newSession, h.clientHandshakeSecret); err != nil {
			return hsError, err
		}
	}
	if err := c.setTrafficKey(EncryptionHandshake, aead.Open, h.newSession, h.serverHandshakeSecret); err != nil {
		return hsError, err
	}

	c.nextMessage()
	h.state13 = state13ReadEncryptedExtensions
	return hsOK, nil
}

func (h *handshake) doReadEncryptedExtensions() (hsWait, error) {
	c := h.ssl
	msg, ok := c.getMessage()
	if !ok {
		return hsReadMessage, nil
	}
	if err := c.checkMessageType(msg, mtEncryptedExtensions); err != nil {
		return hsError, err
	}
	var exts bs.CBS
	body := msg.body
	if !body.GetU16LengthPrefixed(&exts) || body.Len() != 0 {
		return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
	}
	if err := h.parseServerHelloExtensions(exts); err != nil {
		return hsError, errors.Join(err, SSL_R_PARSE_TLSEXT)
	}

	if c.earlyDataAccepted {
		if h.earlySession.cipher != h.newSession.cipher {
			return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_CIPHER_MISMATCH_ON_EARLY_DATA)
		}
		if h.earlySession.earlyALPN != c.alpn {
			return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_ALPN_MISMATCH_ON_EARLY_DATA)
		}
		if h.newSession.hasApplicationSettings {
			return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_UNEXPECTED_EXTENSION_ON_EARLY_DATA)
		}
		h.newSession.hasApplicationSettings = h.earlySession.hasApplicationSettings
		h.newSession.localApplicationSettings = bytes.Clone(h.earlySession.localApplicationSettings)
		h.newSession.peerApplicationSettings = bytes.Clone(h.earlySession.peerApplicationSettings)
	}

	h.newSession.earlyALPN = c.alpn

	if !h.hashMessage(msg) {
		return hsError, ERR_R_INTERNAL_ERROR
	}
	c.nextMessage()
	h.state13 = state13ReadCertificateRequest

	if h.inEarlyData && !c.earlyDataAccepted {
		if err := h.closeEarlyData(EncryptionHandshake); err != nil {
			return hsError, err
		}
		return hsEarlyDataRejected, nil
	}
	return hsOK, nil
}
