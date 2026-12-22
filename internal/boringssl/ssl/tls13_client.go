// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/tls13_client.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
)

type client13State uint8

const (
	state13ReadHelloRetryRequest client13State = iota
	state13SendSecondClientHello
	state13ReadServerHello
	state13ReadEncryptedExtensions
	state13ReadCertificateRequest
	state13ReadServerCertificate
	state13ReadServerCertificateVerify
	state13ServerCertificateReverify
	state13ReadServerFinished
	state13SendEndOfEarlyData
	state13SendClientEncryptedExtensions
	state13SendClientCertificate
	state13SendClientCertificateVerify
	state13CompleteSecondFlight
	state13Done
)

var tls13Zeroes [digest.MaxMDSize]byte

func (h *handshake) closeEarlyData(level EncryptionLevel) error {
	c := h.ssl
	h.canEarlyWrite = false
	if !c.isQUIC() {
		if level == EncryptionInitial {
			return c.setWriteState(EncryptionInitial, aeadContext{}, nil)
		}
		return c.setTrafficKey(EncryptionHandshake, aead.Seal, h.newSession, h.clientHandshakeSecret)
	}
	// QUIC installs the handshake keys without replacing its 0-RTT keys.
	if c.quicWriteLevel != level {
		return internalError("wrong level after early data")
	}
	return nil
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
		h.tls13State = state13ReadServerHello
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
	h.tls13State = state13SendSecondClientHello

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
	h.tls13State = state13ReadServerHello
	return hsFlush, nil
}

func (h *handshake) checkSession(outAlert *byte, session *Session) error {
	if session.sslVersion != h.ssl.version {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return fail(*outAlert, SSL_R_OLD_SESSION_VERSION_NOT_RETURNED)
	}
	if session.cipher.algorithmPRF != h.newCipher.algorithmPRF {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return fail(*outAlert, SSL_R_OLD_SESSION_PRF_HASH_MISMATCH)
	}
	// The client and its cached sessions both use an empty session ID context.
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

	preSharedKeyAllowed := len(h.preSharedKeys) != 0 && c.echStatus != echRejected
	keyShare := newSSLExtension(extKeyShare, len(h.keyShares) != 0)
	preSharedKey := newSSLExtension(extPreSharedKey, preSharedKeyAllowed)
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

	cipherMD := h.newCipher.handshakeDigest()
	pskSecret := tls13Zeroes[:digest.Size(cipherMD)]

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
		h.newSession.renewTimeout(c, c.ctx.sessionPSKDHETimeout)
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
	h.tls13State = state13ReadEncryptedExtensions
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
		if h.earlySession.earlyALPN != c.alpnSelected {
			return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_ALPN_MISMATCH_ON_EARLY_DATA)
		}
		if h.newSession.hasApplicationSettings {
			return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_UNEXPECTED_EXTENSION_ON_EARLY_DATA)
		}
		h.newSession.hasApplicationSettings = h.earlySession.hasApplicationSettings
		h.newSession.localApplicationSettings = bytes.Clone(h.earlySession.localApplicationSettings)
		h.newSession.peerApplicationSettings = bytes.Clone(h.earlySession.peerApplicationSettings)
	}

	h.newSession.earlyALPN = c.alpnSelected

	if !h.hashMessage(msg) {
		return hsError, ERR_R_INTERNAL_ERROR
	}
	c.nextMessage()
	h.tls13State = state13ReadCertificateRequest

	if h.inEarlyData && !c.earlyDataAccepted {
		if err := h.closeEarlyData(EncryptionHandshake); err != nil {
			return hsError, err
		}
		return hsEarlyDataRejected, nil
	}
	return hsOK, nil
}

func (h *handshake) doReadCertificateRequestTLS13() (hsWait, error) {
	c := h.ssl
	// using_certificate only excludes resumed sessions here. This client
	// has no imported PSK credentials.
	if c.sessionReused {
		if c.ctx.ReverifyOnResume && !c.earlyDataAccepted {
			h.tls13State = state13ServerCertificateReverify
			return hsOK, nil
		}
		h.tls13State = state13ReadServerFinished
		return hsOK, nil
	}
	msg, ok := c.getMessage()
	if !ok {
		return hsReadMessage, nil
	}
	if msg.typ != mtCertificateRequest {
		h.tls13State = state13ReadServerCertificate
		return hsOK, nil
	}
	sigAlgs, ca := newSSLExtension(extSignatureAlgorithms, true), newSSLExtension(extCertificateAuthorities, true)
	body := msg.body
	var context, exts, algorithms bs.CBS
	alert := SSL_AD_DECODE_ERROR
	if !body.GetU8LengthPrefixed(&context) ||
		context.Len() != 0 ||
		!body.GetU16LengthPrefixed(&exts) ||
		body.Len() != 0 {
		return hsError, c.sendFatal(alert, SSL_R_DECODE_ERROR)
	}
	if err := parseExtensions(exts, &alert, []*sslExtension{&sigAlgs, &ca}, true); err != nil {
		c.sendAlert(alertFatal, alert)
		return hsError, errors.Join(err, SSL_R_DECODE_ERROR)
	}
	if !sigAlgs.present || !sigAlgs.data.GetU16LengthPrefixed(&algorithms) {
		return hsError, c.sendFatal(alert, SSL_R_DECODE_ERROR)
	}
	if err := h.parsePeerSigAlgs(algorithms); err != nil {
		return hsError, c.sendFatal(alert, errors.Join(err, SSL_R_DECODE_ERROR))
	}
	if ca.present {
		var err error
		h.caNames, err = parseCAList(&alert, &ca.data)
		if err != nil {
			c.sendAlert(alertFatal, alert)
			return hsError, errors.Join(err, SSL_R_ERROR_PARSING_EXTENSION)
		}
		if len(h.caNames) == 0 || ca.data.Len() != 0 {
			return hsError, c.sendFatal(alert, SSL_R_ERROR_PARSING_EXTENSION)
		}
	} else {
		h.caNames = make([][]byte, 0)
	}
	h.certRequest = true

	if !h.hashMessage(msg) {
		return hsError, ERR_R_INTERNAL_ERROR
	}
	c.nextMessage()
	h.tls13State = state13ReadServerCertificate
	return hsOK, nil
}

func (h *handshake) doReadServerCertificateTLS13() (hsWait, error) {
	ssl := h.ssl
	msg, ok := ssl.getMessage()
	if !ok {
		return hsReadMessage, nil
	}
	if msg.typ != mtCompressedCertificate {
		if err := ssl.checkMessageType(msg, mtCertificate); err != nil {
			return hsError, err
		}
	}
	if err := h.processCertificate(msg); err != nil {
		return hsError, err
	}

	if !h.hashMessage(msg) {
		return hsError, ERR_R_INTERNAL_ERROR
	}
	ssl.nextMessage()
	h.tls13State = state13ReadServerCertificateVerify
	return hsOK, nil
}

func (h *handshake) doReadServerCertificateVerify() (hsWait, error) {
	ssl := h.ssl
	msg, ok := ssl.getMessage()
	if !ok {
		return hsReadMessage, nil
	}
	switch err := h.verifyPeerCert(); err {
	case nil:
	case ErrWantCertificateVerify:
		h.tls13State = state13ReadServerCertificateVerify
		return hsCertificateVerify, nil
	default:
		return hsError, err
	}
	if err := ssl.checkMessageType(msg, mtCertificateVerify); err != nil {
		return hsError, err
	}
	if err := h.processCertificateVerify(msg); err != nil {
		return hsError, err
	}

	if !h.hashMessage(msg) {
		return hsError, ERR_R_INTERNAL_ERROR
	}
	ssl.nextMessage()
	h.tls13State = state13ReadServerFinished
	return hsOK, nil
}

func (h *handshake) doServerCertificateReverify() (hsWait, error) {
	switch err := h.reverifyPeerCert(true); err {
	case nil:
	case ErrWantCertificateVerify:
		h.tls13State = state13ServerCertificateReverify
		return hsCertificateVerify, nil
	default:
		return hsError, err
	}
	h.tls13State = state13ReadServerFinished
	return hsOK, nil
}

func (h *handshake) doReadServerFinishedTLS13() (hsWait, error) {
	msg, ok := h.ssl.getMessage()
	if !ok {
		return hsReadMessage, nil
	}
	if err := h.ssl.checkMessageType(msg, mtFinished); err != nil {
		return hsError, err
	}
	if err := h.tls13ProcessFinished(msg); err != nil {
		return hsError, err
	}

	if !h.hashMessage(msg) ||
		!h.advanceKeySchedule(tls13Zeroes[:h.transcript.digestLen()]) ||
		!h.deriveApplicationSecrets() {
		return hsError, ERR_R_INTERNAL_ERROR
	}
	if h.ssl.hasUnprocessedHandshakeData() {
		return hsError, h.ssl.sendFatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_EXCESS_HANDSHAKE_DATA)
	}
	h.ssl.nextMessage()
	h.tls13State = state13SendEndOfEarlyData
	return hsOK, nil
}

func (h *handshake) doSendEndOfEarlyData() (hsWait, error) {
	c := h.ssl
	if c.earlyDataAccepted {
		if !c.isQUIC() {
			var cbb, body bs.CBB
			if !initMessage(&cbb, &body, mtEndOfEarlyData) {
				return hsError, ERR_R_INTERNAL_ERROR
			}
			if err := c.addMessageCBB(&cbb); err != nil {
				return hsError, err
			}
		}
		if err := h.closeEarlyData(EncryptionHandshake); err != nil {
			return hsError, err
		}
	}
	h.tls13State = state13SendClientEncryptedExtensions
	return hsOK, nil
}

func (h *handshake) doSendClientEncryptedExtensions() (hsWait, error) {
	if h.newSession.hasApplicationSettings && !h.ssl.earlyDataAccepted {
		var cbb, body, exts, ext bs.CBB
		typ := extALPSOld
		if h.config.UseNewALPSCodepoint {
			typ = extALPS
		}
		if !initMessage(&cbb, &body, mtEncryptedExtensions) || !body.AddU16LengthPrefixed(&exts) ||
			!exts.AddU16(typ) || !exts.AddU16LengthPrefixed(&ext) || !ext.AddBytes(h.newSession.localApplicationSettings) {
			return hsError, ERR_R_INTERNAL_ERROR
		}
		if err := h.ssl.addMessageCBB(&cbb); err != nil {
			return hsError, err
		}
	}
	h.tls13State = state13SendClientCertificate
	return hsOK, nil
}

func (h *handshake) doSendClientCertificateTLS13() (hsWait, error) {
	if !h.certRequest {
		h.tls13State = state13CompleteSecondFlight
		return hsOK, nil
	}
	if cb := h.config.CertCallback; h.ssl.echStatus != echRejected && cb != nil {
		if err := cb(h.ssl); err != nil {
			if err == ErrWantX509Lookup {
				h.tls13State = state13SendClientCertificate
				return hsX509Lookup, nil
			}
			return hsError, h.ssl.sendFatal(SSL_AD_INTERNAL_ERROR, errors.Join(err, SSL_R_CERT_CB_ERROR))
		}
	}
	if err := h.tls13AddCertificate(); err != nil {
		return hsError, err
	}
	h.tls13State = state13SendClientCertificateVerify
	return hsOK, nil
}

func (h *handshake) doSendClientCertificateVerifyTLS13() (hsWait, error) {
	// Naive supplies no client credential.
	h.tls13State = state13CompleteSecondFlight
	return hsOK, nil
}

func (h *handshake) doCompleteSecondFlight() (hsWait, error) {
	c := h.ssl
	if err := h.tls13AddFinished(); err != nil {
		return hsError, err
	}
	if err := c.setTrafficKey(EncryptionApplication, aead.Seal, h.newSession, h.clientTrafficSecret0); err != nil {
		return hsError, err
	}
	if err := c.setTrafficKey(EncryptionApplication, aead.Open, h.newSession, h.serverTrafficSecret0); err != nil {
		return hsError, err
	}
	if !h.deriveResumptionSecret() {
		return hsError, ERR_R_INTERNAL_ERROR
	}
	h.tls13State = state13Done
	return hsFlush, nil
}

func (h *handshake) tls13ClientHandshake() (hsWait, error) {
	for h.tls13State != state13Done {
		var wait hsWait
		var err error
		switch h.tls13State {
		case state13ReadHelloRetryRequest:
			wait, err = h.doReadHelloRetryRequest()
		case state13SendSecondClientHello:
			wait, err = h.doSendSecondClientHello()
		case state13ReadServerHello:
			wait, err = h.doReadServerHelloTLS13()
		case state13ReadEncryptedExtensions:
			wait, err = h.doReadEncryptedExtensions()
		case state13ReadCertificateRequest:
			wait, err = h.doReadCertificateRequestTLS13()
		case state13ReadServerCertificate:
			wait, err = h.doReadServerCertificateTLS13()
		case state13ReadServerCertificateVerify:
			wait, err = h.doReadServerCertificateVerify()
		case state13ServerCertificateReverify:
			wait, err = h.doServerCertificateReverify()
		case state13ReadServerFinished:
			wait, err = h.doReadServerFinishedTLS13()
		case state13SendEndOfEarlyData:
			wait, err = h.doSendEndOfEarlyData()
		case state13SendClientCertificate:
			wait, err = h.doSendClientCertificateTLS13()
		case state13SendClientEncryptedExtensions:
			wait, err = h.doSendClientEncryptedExtensions()
		case state13SendClientCertificateVerify:
			wait, err = h.doSendClientCertificateVerifyTLS13()
		case state13CompleteSecondFlight:
			wait, err = h.doCompleteSecondFlight()
		default:
			return hsError, internalError("invalid TLS 1.3 client state")
		}
		if wait != hsOK {
			return wait, err
		}
	}
	return hsOK, nil
}

func (c *Conn) processNewSessionTicket(msg message) error {
	if c.writeShutdown != shutdownNone {
		return nil
	}

	session, err := c.createSessionWithTicket(msg.body)
	if err != nil {
		return err
	}

	if cb := c.ctx.NewSessionCallback; cb != nil {
		cb(c, session)
	}
	return nil
}

func (c *Conn) createSessionWithTicket(body bs.CBS) (*Session, error) {
	session := c.establishedSession.duplicate(sessionIncludeNonAuth)
	session.rebaseTime(c)

	var serverTimeout uint32
	var ticketNonce, ticket, extensions bs.CBS
	if !body.GetU32(&serverTimeout) ||
		!body.GetU32(&session.ticketAgeAdd) ||
		!body.GetU8LengthPrefixed(&ticketNonce) ||
		!body.GetU16LengthPrefixed(&ticket) ||
		ticket.Len() == 0 {
		return nil, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
	}
	session.ticket = bytes.Clone(ticket.Data())
	if !body.GetU16LengthPrefixed(&extensions) || body.Len() != 0 {
		return nil, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
	}

	if session.timeout > serverTimeout {
		session.timeout = serverTimeout
	}

	if !session.deriveSessionPSK(ticketNonce.Data()) {
		return nil, ERR_R_INTERNAL_ERROR
	}

	earlyData := newSSLExtension(extEarlyData, true)
	flags := newSSLExtension(extTLSFlags, true)
	alert := SSL_AD_DECODE_ERROR
	if err := parseExtensions(extensions, &alert, []*sslExtension{&earlyData, &flags}, true); err != nil {
		c.sendAlert(alertFatal, alert)
		return nil, err
	}

	if earlyData.present {
		if !earlyData.data.GetU32(&session.ticketMaxEarlyData) || earlyData.data.Len() != 0 {
			return nil, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
		}
		if c.isQUIC() && session.ticketMaxEarlyData != 0xffffffff {
			return nil, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_DECODE_ERROR)
		}
	}

	if flags.present {
		parsed, err := parseFlagsExtensionRequest(flags.data, &alert)
		if err != nil {
			c.sendAlert(alertFatal, alert)
			return nil, err
		}
		if parsed&flagResumptionAcrossNames != 0 {
			session.isResumableAcrossNames = true
		}
	}

	digest := sha256.Sum256(ticket.Data())
	session.sessionID = digest[:]
	session.ticketAgeAddValid = true
	session.notResumable = false
	return session, nil
}
