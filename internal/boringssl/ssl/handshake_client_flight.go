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
		pms = make([]byte, 48)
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
	if h.ssl.alpn == "" {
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

	h.newSession.rebaseTime(uint64(c.ctx.getCurrentTime().Unix()))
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
