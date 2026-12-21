// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/tls13_client.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"crypto/sha256"
	"errors"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func (h *handshake) doReadCertificateRequestTLS13() (hsWait, error) {
	c := h.ssl
	// using_certificate only excludes resumed sessions here. This client
	// has no imported PSK credentials.
	if c.sessionReused {
		if h.ssl.ctx.ReverifyOnResume && !c.earlyDataAccepted {
			h.state13 = state13ServerCertificateReverify
		} else {
			h.state13 = state13ReadServerFinished
		}
		return hsOK, nil
	}
	msg, ok := c.getMessage()
	if !ok {
		return hsReadMessage, nil
	}
	if msg.typ != mtCertificateRequest {
		h.state13 = state13ReadServerCertificate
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
	h.state13 = state13ReadServerCertificate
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
	h.state13 = state13ReadServerCertificateVerify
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
		h.state13 = state13ReadServerCertificateVerify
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
	h.state13 = state13ReadServerFinished
	return hsOK, nil
}

func (h *handshake) doServerCertificateReverify() (hsWait, error) {
	switch err := h.reverifyPeerCert(true); err {
	case nil:
	case ErrWantCertificateVerify:
		h.state13 = state13ServerCertificateReverify
		return hsCertificateVerify, nil
	default:
		return hsError, err
	}
	h.state13 = state13ReadServerFinished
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
	h.state13 = state13SendEndOfEarlyData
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
	h.state13 = state13SendClientEncryptedExtensions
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
	h.state13 = state13SendClientCertificate
	return hsOK, nil
}

func (h *handshake) doSendClientCertificateTLS13() (hsWait, error) {
	if !h.certRequest {
		h.state13 = state13CompleteSecondFlight
		return hsOK, nil
	}
	if cb := h.config.CertCallback; h.ssl.echStatus != echRejected && cb != nil {
		if err := cb(h.ssl); err != nil {
			if err == ErrWantX509Lookup {
				h.state13 = state13SendClientCertificate
				return hsX509Lookup, nil
			}
			return hsError, h.ssl.sendFatal(SSL_AD_INTERNAL_ERROR, errors.Join(err, SSL_R_CERT_CB_ERROR))
		}
	}
	if err := h.tls13AddCertificate(); err != nil {
		return hsError, err
	}
	h.state13 = state13SendClientCertificateVerify
	return hsOK, nil
}

func (h *handshake) doSendClientCertificateVerifyTLS13() (hsWait, error) {
	// Naive supplies no client credential.
	h.state13 = state13CompleteSecondFlight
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
	h.state13 = state13Done
	return hsFlush, nil
}

func (h *handshake) tls13ClientHandshake() (hsWait, error) {
	for h.state13 != state13Done {
		var wait hsWait
		var err error
		switch h.state13 {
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
		case state13SendClientEncryptedExtensions:
			wait, err = h.doSendClientEncryptedExtensions()
		case state13SendClientCertificate:
			wait, err = h.doSendClientCertificateTLS13()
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
	session := c.established.duplicate(sessionIncludeNonAuth)
	session.rebaseTime(uint64(c.ctx.getCurrentTime().Unix()))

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
			session.resumableAcrossNames = true
		}
	}

	digest := sha256.Sum256(ticket.Data())
	session.sessionID = digest[:]
	session.ticketAgeAddValid = true
	session.notResumable = false
	return session, nil
}
