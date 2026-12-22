// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/handshake_client.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/rsa"
)

type clientState uint8

const (
	stateStartConnect clientState = iota
	stateEnterEarlyData
	stateEarlyReverifyServerCertificate
	stateReadServerHello
	stateTLS13
	stateReadServerCertificate
	stateReadCertificateStatus
	stateVerifyServerCertificate
	stateReverifyServerCertificate
	stateReadServerKeyExchange
	stateReadCertificateRequest
	stateReadServerHelloDone
	stateSendClientCertificate
	stateSendClientKeyExchange
	stateSendClientCertificateVerify
	stateSendClientFinished
	stateFinishFlight
	stateReadSessionTicket
	stateProcessChangeCipherSpec
	stateReadServerFinished
	stateFinishClientHandshake
	stateDone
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
			h.handshakeErr = SSL_R_NO_CIPHERS_AVAILABLE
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
		if h.handshakeErr != nil {
			return h.handshakeErr
		}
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

func parseServerVersion(outAlert *byte, serverHello parsedServerHello) (uint16, error) {
	if serverHello.legacyVersion != TLS12 {
		return serverHello.legacyVersion, nil
	}

	supportedVersions := newSSLExtension(extSupportedVersions, true)
	if err := parseExtensions(serverHello.extensions, outAlert, []*sslExtension{&supportedVersions}, true); err != nil {
		return 0, err
	}
	if !supportedVersions.present {
		return serverHello.legacyVersion, nil
	}

	var version uint16
	if !supportedVersions.data.GetU16(&version) || supportedVersions.data.Len() != 0 {
		*outAlert = SSL_AD_DECODE_ERROR
		return 0, decodeError("invalid supported_versions")
	}
	return version, nil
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
	if s.sslVersion < TLS13 || s.ticketMaxEarlyData == 0 {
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
		if !h.supportsVersion(s.sslVersion) ||
			(h.selectedECHConfig != nil && s.sslVersion < TLS13) ||
			st == sessionNotResumable ||
			(st == sessionTicket && c.GetOptions()&SSL_OP_NO_TICKET != 0) ||
			!s.timeValid(c) ||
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
	h.ssl.version = h.earlySession.sslVersion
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

type parsedServerHello struct {
	raw               []byte
	legacyVersion     uint16
	random            bs.CBS
	sessionID         bs.CBS
	cipherSuite       uint16
	compressionMethod uint8
	extensions        bs.CBS
}

func parseServerHello(outAlert *byte, msg message) (parsedServerHello, error) {
	var out parsedServerHello
	if msg.typ != mtServerHello {
		*outAlert = SSL_AD_UNEXPECTED_MESSAGE
		return out, fail(*outAlert, SSL_R_UNEXPECTED_MESSAGE)
	}
	out.raw = msg.raw
	body := msg.body
	if !body.GetU16(&out.legacyVersion) ||
		!body.GetBytes(&out.random, ssl3RandomSize) ||
		!body.GetU8LengthPrefixed(&out.sessionID) ||
		out.sessionID.Len() > sessionIDSize ||
		!body.GetU16(&out.cipherSuite) ||
		!body.GetU8(&out.compressionMethod) {
		*outAlert = SSL_AD_DECODE_ERROR
		return out, fail(*outAlert, SSL_R_DECODE_ERROR)
	}

	if (body.Len() != 0 && !body.GetU16LengthPrefixed(&out.extensions)) || body.Len() != 0 {
		*outAlert = SSL_AD_DECODE_ERROR
		return out, fail(*outAlert, SSL_R_DECODE_ERROR)
	}

	return out, nil
}

func (h *handshake) doReadServerHello() (hsWait, error) {
	c := h.ssl
	msg, ok := c.getMessage()
	if !ok {
		return hsReadServerHello, nil
	}

	alert := SSL_AD_DECODE_ERROR
	serverHello, err := parseServerHello(&alert, msg)
	if err != nil {
		c.sendAlert(alertFatal, alert)
		return hsError, err
	}
	serverVersion, err := parseServerVersion(&alert, serverHello)
	if err != nil {
		c.sendAlert(alertFatal, alert)
		return hsError, err
	}

	if !h.supportsVersion(serverVersion) {
		return hsError, c.sendFatal(SSL_AD_PROTOCOL_VERSION, SSL_R_UNSUPPORTED_PROTOCOL)
	}

	if !c.initialHandshakeComplete {
		c.version = serverVersion
		h.isEarlyVersion = false
	} else if serverVersion != c.version {
		return hsError, c.sendFatal(SSL_AD_PROTOCOL_VERSION, SSL_R_WRONG_SSL_VERSION)
	}

	if h.earlyDataOffered && c.version != h.earlySession.sslVersion {
		h.canEarlyWrite = false
		return hsError, c.sendFatal(SSL_AD_PROTOCOL_VERSION, SSL_R_WRONG_VERSION_ON_EARLY_DATA)
	}

	if c.version >= TLS13 {
		h.state = stateTLS13
		return hsOK, nil
	}

	h.keyShares = nil
	h.preSharedKeys = nil
	h.doneWritingClientHello()

	if h.selectedECHConfig != nil {
		c.echStatus = echRejected
	}
	copy(c.serverRandom[:], serverHello.random.Data())

	if !c.initialHandshakeComplete && h.maxVersion >= TLS13 {
		suffix := string(c.serverRandom[len(c.serverRandom)-len(tls13DowngradeRandom):])
		if suffix == tls12DowngradeRandom || suffix == tls13DowngradeRandom ||
			suffix == jdk11DowngradeRandom {
			return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_TLS13_DOWNGRADE)
		}
	}

	cipher := GetCipherByValue(serverHello.cipherSuite)
	maskA, maskK := h.getClientDisabled()
	if cipher == nil ||
		cipher.algorithmMKey&maskK != 0 ||
		cipher.algorithmAuth&maskA != 0 ||
		cipher.minVersion() > c.version ||
		cipher.maxVersion() < c.version ||
		!c.getCiphers().contains(serverHello.cipherSuite) {
		return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_WRONG_CIPHER_RETURNED)
	}
	h.newCipher = cipher

	if len(h.sessionID) > 0 && serverHello.sessionID.MemEqual(h.sessionID) {
		if c.session == nil || c.echStatus == echRejected {
			return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_SERVER_ECHOED_INVALID_SESSION_ID)
		}
		if c.session.sslVersion != c.version {
			return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_OLD_SESSION_VERSION_NOT_RETURNED)
		}
		if c.session.cipher != h.newCipher {
			return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_OLD_SESSION_CIPHER_NOT_RETURNED)
		}
		// The client and its cached sessions both use an empty session ID context.
		c.sessionReused = true
	} else {
		c.setSession(nil)
		h.getNewSession()
		h.newSession.sessionID = bytes.Clone(serverHello.sessionID.Data())
		h.newSession.cipher = h.newCipher
	}

	if !h.transcript.initHash(h.newCipher) || !h.hashMessage(msg) {
		return hsError, c.sendFatal(SSL_AD_INTERNAL_ERROR, ERR_R_INTERNAL_ERROR)
	}
	if c.session != nil || !h.newCipher.usesCertificateAuth() {
		h.transcript.freeBuffer()
	}

	if serverHello.compressionMethod != 0 {
		return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_UNSUPPORTED_COMPRESSION_ALGORITHM)
	}

	if err := h.parseServerHelloExtensions(serverHello.extensions); err != nil {
		return hsError, errors.Join(err, SSL_R_PARSE_TLSEXT)
	}

	if c.session != nil && h.extendedMasterSecret != c.session.extendedMasterSecret {
		if c.session.extendedMasterSecret {
			return hsError, c.sendFatal(SSL_AD_HANDSHAKE_FAILURE, SSL_R_RESUMED_EMS_SESSION_WITHOUT_EMS_EXTENSION)
		}
		return hsError, c.sendFatal(SSL_AD_HANDSHAKE_FAILURE, SSL_R_RESUMED_NON_EMS_SESSION_WITH_EMS_EXTENSION)
	}

	c.nextMessage()

	if c.session != nil {
		if h.ssl.ctx.ReverifyOnResume && h.newCipher.usesCertificateAuth() {
			h.state = stateReverifyServerCertificate
		} else {
			h.state = stateReadSessionTicket
		}
		return hsOK, nil
	}
	h.state = stateReadServerCertificate
	return hsOK, nil
}

func (h *handshake) doTLS13() (hsWait, error) {
	wait, err := h.tls13ClientHandshake()
	if wait == hsOK {
		h.state = stateFinishClientHandshake
	}
	return wait, err
}

func (h *handshake) doReadServerCertificate() (hsWait, error) {
	c := h.ssl
	if !h.newCipher.usesCertificateAuth() {
		h.state = stateReadCertificateStatus
		return hsOK, nil
	}
	msg, ok := c.getMessage()
	if !ok {
		return hsReadMessage, nil
	}
	if err := c.checkMessageType(msg, mtCertificate); err != nil {
		return hsError, err
	}

	if !h.hashMessage(msg) {
		return hsError, ERR_R_INTERNAL_ERROR
	}

	body := msg.body
	alert := SSL_AD_DECODE_ERROR
	if err := h.parseCertChain(&alert, &body); err != nil {
		c.sendAlert(alertFatal, alert)
		return hsError, err
	}
	if !h.newSession.hasPeerCred() || body.Len() != 0 {
		return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
	}
	if err := h.checkLeafCertificate(); err != nil {
		return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, err)
	}

	c.nextMessage()
	h.state = stateReadCertificateStatus
	return hsOK, nil
}

func (h *handshake) doReadCertificateStatus() (hsWait, error) {
	c := h.ssl
	if !h.certificateStatusExpected {
		h.state = stateVerifyServerCertificate
		return hsOK, nil
	}
	msg, ok := c.getMessage()
	if !ok {
		return hsReadMessage, nil
	}
	if msg.typ != mtCertificateStatus {
		h.state = stateVerifyServerCertificate
		return hsOK, nil
	}

	if !h.hashMessage(msg) {
		return hsError, ERR_R_INTERNAL_ERROR
	}

	certificateStatus := msg.body
	var ocspResponse bs.CBS
	var statusType uint8
	if !certificateStatus.GetU8(&statusType) ||
		statusType != statusTypeOCSP ||
		!certificateStatus.GetU24LengthPrefixed(&ocspResponse) ||
		ocspResponse.Len() == 0 ||
		certificateStatus.Len() != 0 {
		return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
	}

	h.newSession.ocspResponse = bytes.Clone(ocspResponse.Data())

	c.nextMessage()
	h.state = stateVerifyServerCertificate
	return hsOK, nil
}

func (h *handshake) doVerifyServerCertificate() (hsWait, error) {
	if !h.newCipher.usesCertificateAuth() {
		h.state = stateReadServerKeyExchange
		return hsOK, nil
	}
	switch err := h.verifyPeerCert(); err {
	case nil:
	case ErrWantCertificateVerify:
		h.state = stateVerifyServerCertificate
		return hsCertificateVerify, nil
	default:
		return hsError, err
	}
	h.state = stateReadServerKeyExchange
	return hsOK, nil
}

func (h *handshake) doReverifyServerCertificate() (hsWait, error) {
	switch err := h.reverifyPeerCert(true); err {
	case nil:
	case ErrWantCertificateVerify:
		h.state = stateReverifyServerCertificate
		return hsCertificateVerify, nil
	default:
		return hsError, err
	}
	h.state = stateReadSessionTicket
	return hsOK, nil
}

const namedCurveType = 3

func (h *handshake) doReadServerKeyExchange() (hsWait, error) {
	c := h.ssl
	msg, ok := c.getMessage()
	if !ok {
		return hsReadMessage, nil
	}
	if msg.typ != mtServerKeyExchange {
		if h.newCipher.requiresServerKeyExchange() {
			return hsError, c.sendFatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_UNEXPECTED_MESSAGE)
		}
		h.state = stateReadCertificateRequest
		return hsOK, nil
	}

	if !h.hashMessage(msg) {
		return hsError, ERR_R_INTERNAL_ERROR
	}

	algK := h.newCipher.algorithmMKey
	serverKeyExchange := msg.body

	if algK&kECDHE != 0 {
		var groupType uint8
		var groupID uint16
		var point bs.CBS
		if !serverKeyExchange.GetU8(&groupType) ||
			groupType != namedCurveType ||
			!serverKeyExchange.GetU16(&groupID) ||
			!serverKeyExchange.GetU8LengthPrefixed(&point) {
			return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
		}
		if !h.checkGroupID(groupID) {
			return hsError, c.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_WRONG_CURVE)
		}
		h.newSession.groupID = groupID
		h.peerKey = bytes.Clone(point.Data())
	} else {
		// getClientDisabled excludes TLS 1.2 PSKs, including ECDHE-PSK.
		return hsError, c.sendFatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_UNEXPECTED_MESSAGE)
	}

	var parameter bs.CBS
	parameter.Init(msg.body.Data()[:msg.body.Len()-serverKeyExchange.Len()])

	if h.newCipher.usesCertificateAuth() {
		var signatureAlgorithm uint16
		if !serverKeyExchange.GetU16(&signatureAlgorithm) {
			return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
		}
		alert := SSL_AD_DECODE_ERROR
		if err := h.checkPeerSigAlg(&alert, signatureAlgorithm); err != nil {
			c.sendAlert(alertFatal, alert)
			return hsError, err
		}
		h.newSession.peerSignatureAlgorithm = signatureAlgorithm

		var signature bs.CBS
		if !serverKeyExchange.GetU16LengthPrefixed(&signature) || serverKeyExchange.Len() != 0 {
			return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
		}

		var transcript bs.CBB
		var transcriptData []byte
		if !transcript.Init(2*len(c.clientRandom)+parameter.Len()) ||
			!transcript.AddBytes(c.clientRandom[:]) ||
			!transcript.AddBytes(c.serverRandom[:]) ||
			!transcript.AddBytes(parameter.Data()) ||
			!transcript.FinishArray(&transcriptData) {
			return hsError, c.sendFatal(SSL_AD_INTERNAL_ERROR, ERR_R_INTERNAL_ERROR)
		}
		if !publicKeyVerify(c.version, signature.Data(), signatureAlgorithm, h.peerPubKey, transcriptData) {
			return hsError, c.sendFatal(SSL_AD_DECRYPT_ERROR, SSL_R_BAD_SIGNATURE)
		}
	} else if serverKeyExchange.Len() > 0 {
		return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_EXTRA_DATA_IN_MESSAGE)
	}

	c.nextMessage()
	h.state = stateReadCertificateRequest
	return hsOK, nil
}

func (h *handshake) doReadCertificateRequest() (hsWait, error) {
	c := h.ssl
	if !h.newCipher.usesCertificateAuth() {
		h.state = stateReadServerHelloDone
		return hsOK, nil
	}
	msg, ok := c.getMessage()
	if !ok {
		return hsReadMessage, nil
	}
	if msg.typ == mtServerHelloDone {
		h.transcript.freeBuffer()
		h.state = stateReadServerHelloDone
		return hsOK, nil
	}
	if err := c.checkMessageType(msg, mtCertificateRequest); err != nil {
		return hsError, err
	}

	if !h.hashMessage(msg) {
		return hsError, ERR_R_INTERNAL_ERROR
	}

	body := msg.body
	var types bs.CBS
	if !body.GetU8LengthPrefixed(&types) {
		return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
	}
	h.certificateTypes = bytes.Clone(types.Data())

	if c.version >= TLS12 {
		var supportedSignatureAlgorithms bs.CBS
		if !body.GetU16LengthPrefixed(&supportedSignatureAlgorithms) {
			return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
		}
		if err := h.parsePeerSigAlgs(supportedSignatureAlgorithms); err != nil {
			return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, errors.Join(err, SSL_R_DECODE_ERROR))
		}
	}

	alert := SSL_AD_DECODE_ERROR
	caNames, err := parseCAList(&alert, &body)
	if err != nil {
		c.sendAlert(alertFatal, alert)
		return hsError, err
	}
	if body.Len() != 0 {
		return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
	}

	h.certRequest = true
	h.caNames = caNames

	c.nextMessage()
	h.state = stateReadServerHelloDone
	return hsOK, nil
}

func (h *handshake) doReadServerHelloDone() (hsWait, error) {
	c := h.ssl
	msg, ok := c.getMessage()
	if !ok {
		return hsReadMessage, nil
	}
	if err := c.checkMessageType(msg, mtServerHelloDone); err != nil {
		return hsError, err
	}

	if !h.hashMessage(msg) {
		return hsError, ERR_R_INTERNAL_ERROR
	}
	if msg.body.Len() != 0 {
		return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
	}
	if c.hasUnprocessedHandshakeData() {
		return hsError, c.sendFatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_EXCESS_HANDSHAKE_DATA)
	}

	c.nextMessage()
	h.state = stateSendClientCertificate
	return hsOK, nil
}

func (h *handshake) doSendClientCertificate() (hsWait, error) {
	if !h.certRequest {
		h.state = stateSendClientKeyExchange
		return hsOK, nil
	}
	if cb := h.config.CertCallback; h.ssl.echStatus != echRejected && cb != nil {
		if err := cb(h.ssl); err != nil {
			if err == ErrWantX509Lookup {
				h.state = stateSendClientCertificate
				return hsX509Lookup, nil
			}
			return hsError, h.ssl.sendFatal(SSL_AD_INTERNAL_ERROR, errors.Join(err, SSL_R_CERT_CB_ERROR))
		}
	}
	h.transcript.freeBuffer()
	if err := h.sendTLS12Certificate(); err != nil {
		return hsError, err
	}
	h.state = stateSendClientKeyExchange
	return hsOK, nil
}

func (h *handshake) doSendClientKeyExchange() (hsWait, error) {
	c := h.ssl
	var cbb, body bs.CBB
	if !initMessage(&cbb, &body, mtClientKeyExchange) {
		return hsError, ERR_R_INTERNAL_ERROR
	}

	var pms []byte
	algK := h.newCipher.algorithmMKey
	if h.newCipher.usesCertificateAuth() {
		leaf := h.newSession.certs[0]
		var leafCBS bs.CBS
		leafCBS.Init(leaf)
		intendedUse := uint32(keyUsageDigitalSignature)
		if algK&kRSA != 0 {
			intendedUse = keyUsageEncipherment
		}
		if err := certCheckKeyUsage(leafCBS, intendedUse); err != nil {
			return hsError, err
		}
	}

	if algK&kRSA != 0 {
		key := h.peerPubKey.Get0RSA()
		if key == nil {
			return hsError, ERR_R_INTERNAL_ERROR
		}
		pms = make([]byte, maxMasterKeyLength)
		pms[0] = byte(h.clientVersion >> 8)
		pms[1] = byte(h.clientVersion)
		if _, err := rand.Read(pms[2:]); err != nil {
			return hsError, err
		}

		var encPMS bs.CBB
		var ptr []byte
		var encPMSLen int
		if !body.AddU16LengthPrefixed(&encPMS) ||
			!encPMS.Reserve(&ptr, key.Size()) ||
			!rsa.EncryptPKCS1(key, &encPMSLen, ptr, pms) ||
			!encPMS.DidWrite(encPMSLen) ||
			!body.Flush() {
			return hsError, errors.New("TLS: encrypting RSA premaster secret")
		}
	} else if algK&kECDHE != 0 {
		var child bs.CBB
		if !body.AddU8LengthPrefixed(&child) {
			return hsError, ERR_R_INTERNAL_ERROR
		}

		kem, ok := createKeyShare(h.newSession.groupID).(ecdheKeyShare)
		alert := SSL_AD_DECODE_ERROR
		if !ok {
			return hsError, c.sendFatal(alert, errors.New("invalid ECDHE group"))
		}
		var err error
		pms, err = kem.encap(&child, &alert, h.peerKey)
		if err != nil {
			return hsError, c.sendFatal(alert, err)
		}
		if !body.Flush() {
			return hsError, ERR_R_INTERNAL_ERROR
		}
		h.peerKey = nil
	} else {
		return hsError, c.sendFatal(SSL_AD_HANDSHAKE_FAILURE, ERR_R_INTERNAL_ERROR)
	}

	if err := c.addMessageCBB(&cbb); err != nil {
		return hsError, err
	}

	h.newSession.secret = h.generateMasterSecret(pms)
	if h.newSession.secret == nil {
		return hsError, ERR_R_INTERNAL_ERROR
	}
	h.newSession.extendedMasterSecret = h.extendedMasterSecret
	h.state = stateSendClientCertificateVerify
	return hsOK, nil
}

func (h *handshake) doSendClientCertificateVerify() (hsWait, error) {
	// No client credential is configured by Naive.
	h.state = stateSendClientFinished
	return hsOK, nil
}

func (h *handshake) doSendClientFinished() (hsWait, error) {
	if err := h.ssl.addChangeCipherSpec(); err != nil {
		return hsError, err
	}
	if err := h.changeCipherState(aead.Seal); err != nil {
		return hsError, err
	}
	if err := h.sendFinished(); err != nil {
		return hsError, err
	}
	h.state = stateFinishFlight
	return hsFlush, nil
}

func (h *handshake) canFalseStart() bool {
	if h.ssl.version != TLS12 || h.newCipher.algorithmMKey != kECDHE || h.newCipher.algorithmMAC != macAEAD {
		return false
	}
	if h.ssl.echStatus == echRejected {
		return false
	}
	if h.ssl.alpnSelected == "" {
		return false
	}
	return true
}

func (h *handshake) doFinishFlight() (hsWait, error) {
	if h.ssl.session != nil {
		h.state = stateFinishClientHandshake
		return hsOK, nil
	}
	if !h.recordHandshakeHashesForChannelID() {
		return hsError, ERR_R_INTERNAL_ERROR
	}
	h.state = stateReadSessionTicket
	if h.ssl.GetMode()&SSL_MODE_ENABLE_FALSE_START != 0 && h.canFalseStart() && !h.ssl.initialHandshakeComplete {
		h.inFalseStart = true
		h.canEarlyWrite = true
		return hsEarlyReturn, nil
	}
	return hsOK, nil
}

func (h *handshake) doReadSessionTicket() (hsWait, error) {
	c := h.ssl
	if !h.ticketExpected {
		h.state = stateProcessChangeCipherSpec
		return hsReadChangeCipherSpec, nil
	}

	msg, ok := c.getMessage()
	if !ok {
		return hsReadMessage, nil
	}
	if err := c.checkMessageType(msg, mtNewSessionTicket); err != nil {
		return hsError, err
	}

	if !h.hashMessage(msg) {
		return hsError, ERR_R_INTERNAL_ERROR
	}

	newSessionTicket := msg.body
	var ticket bs.CBS
	var ticketLifetimeHint uint32
	if !newSessionTicket.GetU32(&ticketLifetimeHint) ||
		!newSessionTicket.GetU16LengthPrefixed(&ticket) ||
		newSessionTicket.Len() != 0 {
		return hsError, c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
	}

	if ticket.Len() == 0 {
		h.ticketExpected = false
		c.nextMessage()
		h.state = stateProcessChangeCipherSpec
		return hsReadChangeCipherSpec, nil
	}

	if c.session != nil {
		h.newSession = c.session.duplicate(sessionIncludeNonAuth)
	}

	h.newSession.rebaseTime(c)
	h.newSession.ticket = bytes.Clone(ticket.Data())
	h.newSession.ticketLifetimeHint = ticketLifetimeHint

	sessionID := sha256.Sum256(ticket.Data())
	h.newSession.sessionID = sessionID[:]

	c.nextMessage()
	h.state = stateProcessChangeCipherSpec
	return hsReadChangeCipherSpec, nil
}

func (h *handshake) doProcessChangeCipherSpec() (hsWait, error) {
	if err := h.changeCipherState(aead.Open); err != nil {
		return hsError, err
	}
	h.state = stateReadServerFinished
	return hsOK, nil
}

func (h *handshake) doReadServerFinished() (hsWait, error) {
	if wait, err := h.getFinished(); wait != hsOK {
		return wait, err
	}
	if h.ssl.session != nil {
		h.state = stateSendClientFinished
		return hsOK, nil
	}
	h.state = stateFinishClientHandshake
	return hsOK, nil
}

func (h *handshake) doFinishClientHandshake() (hsWait, error) {
	c := h.ssl
	if c.echStatus == echRejected {
		h.echAuthenticatedReject = true
		return hsError, c.sendFatal(SSL_AD_ECH_REQUIRED, SSL_R_ECH_REJECTED)
	}
	c.onHandshakeComplete()
	hasNewSession := h.newSession != nil
	if hasNewSession {
		c.establishedSession = h.newSession.duplicate(sessionDupAll)
		if !c.initialHandshakeComplete {
			c.establishedSession.notResumable = false
		}
		h.newSession = nil
	} else {
		c.establishedSession = c.session
	}
	h.handshakeFinalized = true
	c.initialHandshakeComplete = true
	if hasNewSession {
		c.updateCache()
	}
	h.state = stateDone
	return hsOK, nil
}

func (h *handshake) clientHandshake() (hsWait, error) {
	for h.state != stateDone {
		var wait hsWait
		var err error
		switch h.state {
		case stateStartConnect:
			wait, err = h.doStartConnect()
		case stateEnterEarlyData:
			wait, err = h.doEnterEarlyData()
		case stateEarlyReverifyServerCertificate:
			wait, err = h.doEarlyReverifyServerCertificate()
		case stateReadServerHello:
			wait, err = h.doReadServerHello()
		case stateTLS13:
			wait, err = h.doTLS13()
		case stateReadServerCertificate:
			wait, err = h.doReadServerCertificate()
		case stateReadCertificateStatus:
			wait, err = h.doReadCertificateStatus()
		case stateVerifyServerCertificate:
			wait, err = h.doVerifyServerCertificate()
		case stateReverifyServerCertificate:
			wait, err = h.doReverifyServerCertificate()
		case stateReadServerKeyExchange:
			wait, err = h.doReadServerKeyExchange()
		case stateReadCertificateRequest:
			wait, err = h.doReadCertificateRequest()
		case stateReadServerHelloDone:
			wait, err = h.doReadServerHelloDone()
		case stateSendClientCertificate:
			wait, err = h.doSendClientCertificate()
		case stateSendClientKeyExchange:
			wait, err = h.doSendClientKeyExchange()
		case stateSendClientCertificateVerify:
			wait, err = h.doSendClientCertificateVerify()
		case stateSendClientFinished:
			wait, err = h.doSendClientFinished()
		case stateFinishFlight:
			wait, err = h.doFinishFlight()
		case stateReadSessionTicket:
			wait, err = h.doReadSessionTicket()
		case stateProcessChangeCipherSpec:
			wait, err = h.doProcessChangeCipherSpec()
		case stateReadServerFinished:
			wait, err = h.doReadServerFinished()
		case stateFinishClientHandshake:
			wait, err = h.doFinishClientHandshake()
		default:
			return hsError, internalError("invalid handshake state")
		}
		if wait != hsOK {
			return wait, err
		}
	}
	return hsOK, nil
}
