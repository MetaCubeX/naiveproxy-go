// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/handshake_client.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"errors"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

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

	h.newSession.ocsp = bytes.Clone(ocspResponse.Data())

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
