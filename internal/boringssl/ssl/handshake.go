// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/handshake.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func newHandshake(c *Conn) (*handshake, error) {
	h := &handshake{ssl: c, wait: hsOK}
	if _, err := rand.Read(h.greaseSeed[:]); err != nil {
		return nil, err
	}
	h.transcript.init()
	h.config = c.config
	if h.config == nil {
		return nil, ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	return h, nil
}

func (c *Conn) checkMessageType(msg message, want byte) error {
	if msg.typ != want {
		return c.sendFatal(SSL_AD_UNEXPECTED_MESSAGE, fmt.Errorf("%w: got type %d, wanted type %d", SSL_R_UNEXPECTED_MESSAGE, msg.typ, want))
	}
	return nil
}

func (c *Conn) addMessageCBB(cbb *bs.CBB) error {
	var msg []byte
	if !finishMessage(cbb, &msg) {
		return errors.New("TLS: could not finish TLS message")
	}
	return c.addMessage(msg)
}

func (c *Conn) maxHandshakeMessageLen() int {
	const maxMessageLen = 16384
	if c.InInit() {
		if maxMessageLen < MaxCertList {
			return MaxCertList
		}
		return maxMessageLen
	}
	if c.version < TLS13 {
		return 0
	}
	if maxMessageLen < MaxCertList {
		return MaxCertList
	}
	return maxMessageLen
}

func (h *handshake) hashMessage(msg message) bool {
	return h.transcript.update(msg.raw)
}

func parseExtensions(in bs.CBS, outAlert *byte, extensions []*sslExtension, ignoreUnknown bool) error {
	total := in.Len()
	for _, ext := range extensions {
		ext.present = false
		ext.data.Init(nil)
		ext.offset = 0
	}
	for in.Len() > 0 {
		var typ uint16
		var data bs.CBS
		if !in.GetU16(&typ) || !in.GetU16LengthPrefixed(&data) {
			*outAlert = SSL_AD_DECODE_ERROR
			return fail(*outAlert, SSL_R_PARSE_TLSEXT)
		}
		var found *sslExtension
		for _, ext := range extensions {
			if typ == ext.typ && ext.allowed {
				found = ext
				break
			}
		}
		if found == nil {
			if ignoreUnknown {
				continue
			}
			*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
			return unexpectedExtension(typ)
		}
		if found.present {
			*outAlert = SSL_AD_ILLEGAL_PARAMETER
			return fail(*outAlert, SSL_R_DUPLICATE_EXTENSION)
		}
		found.present = true
		found.data = data
		found.offset = total - in.Len() - data.Len()
	}
	return nil
}

func unexpectedExtension(typ uint16) error {
	return fail(SSL_AD_UNSUPPORTED_EXTENSION, fmt.Errorf("%w: extension %d", SSL_R_UNEXPECTED_EXTENSION, typ))
}

func peerCertificatesEqual(a, b *Session) bool {
	if a.hasPeerCred() != b.hasPeerCred() {
		return false
	}
	if len(a.certs) != len(b.certs) {
		return false
	}
	for i, cert := range a.certs {
		if !bytes.Equal(cert, b.certs[i]) {
			return false
		}
	}
	return true
}

func (h *handshake) verifyPeerCert() error {
	ssl := h.ssl
	prevSession := ssl.establishedSession
	if prevSession != nil {
		if !peerCertificatesEqual(h.newSession, prevSession) {
			return ssl.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_SERVER_CERT_CHANGED)
		}
		h.newSession.ocspResponse = prevSession.ocspResponse
		h.newSession.signedCertTimestampList = prevSession.signedCertTimestampList
		h.newSession.verifyResult = prevSession.verifyResult
		return nil
	}

	alert := SSL_AD_CERTIFICATE_UNKNOWN
	var ret error
	if h.config.CustomVerifyCallback != nil {
		ret = h.config.CustomVerifyCallback(h.ctx, ssl, &alert)
	} else {
		ret = errors.New("TLS: missing certificate verifier")
	}
	switch ret {
	case nil:
		h.newSession.verifyResult = x509VOK
	case ErrWantCertificateVerify:
		// ssl_verify_retry leaves the session's verification result unset.
	default:
		h.newSession.verifyResult = x509VErrApplicationVerification
		return ssl.sendFatal(alert, errors.Join(ret, SSL_R_CERTIFICATE_VERIFY_FAILED))
	}
	return ret
}

func (h *handshake) reverifyPeerCert(sendAlert bool) error {
	alert := SSL_AD_CERTIFICATE_UNKNOWN
	var err error
	if h.config.CustomVerifyCallback != nil {
		err = h.config.CustomVerifyCallback(h.ctx, h.ssl, &alert)
	} else {
		err = errors.New("TLS: missing certificate verifier")
	}
	if err != nil && err != ErrWantCertificateVerify {
		err = errors.Join(err, SSL_R_CERTIFICATE_VERIFY_FAILED)
		if sendAlert {
			return h.ssl.sendFatal(alert, err)
		}
	}
	return err
}

func (h *handshake) greaseIndexToValue(index int) uint16 {
	v := uint16(h.greaseSeed[index]&0xf0 | 0x0a)
	return v | v<<8
}

func (h *handshake) greaseValue(index int) uint16 {
	v := h.greaseIndexToValue(index)
	if index == greaseExtension2 && v == h.greaseIndexToValue(greaseExtension1) {
		v ^= 0x1010
	}
	return v
}

func (h *handshake) getFinished() (hsWait, error) {
	c := h.ssl
	msg, ok := c.getMessage()
	if !ok {
		return hsReadMessage, nil
	}
	if err := c.checkMessageType(msg, mtFinished); err != nil {
		return hsError, err
	}

	finished := h.transcript.getFinishedMAC(h.session().secret, true)
	if finished == nil || !h.hashMessage(msg) {
		return hsError, ERR_R_INTERNAL_ERROR
	}

	if !msg.body.MemEqual(finished) {
		return hsError, c.sendFatal(SSL_AD_DECRYPT_ERROR, SSL_R_DIGEST_CHECK_FAILED)
	}

	c.previousServerFinished = finished

	if c.hasUnprocessedHandshakeData() {
		return hsError, c.sendFatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_EXCESS_HANDSHAKE_DATA)
	}

	c.nextMessage()
	return hsOK, nil
}

func (h *handshake) sendFinished() error {
	c := h.ssl
	session := h.session()
	finished := h.transcript.getFinishedMAC(session.secret, false)
	if finished == nil {
		return ERR_R_INTERNAL_ERROR
	}
	c.previousClientFinished = finished

	var cbb, body bs.CBB
	if !initMessage(&cbb, &body, mtFinished) || !body.AddBytes(finished) {
		return ERR_R_INTERNAL_ERROR
	}
	return c.addMessageCBB(&cbb)
}

func (h *handshake) sendTLS12Certificate() error {
	var cbb, body, certs bs.CBB
	if !initMessage(&cbb, &body, mtCertificate) ||
		!body.AddU24LengthPrefixed(&certs) {
		return ERR_R_INTERNAL_ERROR
	}
	// No client credential has been installed.
	return h.ssl.addMessageCBB(&cbb)
}

func (h *handshake) session() *Session {
	if h.newSession != nil {
		return h.newSession
	}
	return h.ssl.session
}

func (h *handshake) runHandshake() (earlyReturn bool, err error) {
	ssl := h.ssl
	for {
		// Keep waits on flush or a record until the BIO can make progress.
		// A callback wait clears itself so the next entry invokes it again.
		switch h.wait {
		case hsError:
			return false, h.handshakeErr
		case hsFlush:
			if err := ssl.flush(); err != nil {
				return false, err
			}
		case hsReadServerHello, hsReadMessage, hsReadChangeCipherSpec:
			if ssl.isQUIC() {
				h.wait = hsOK
				return false, ErrWantRead
			}
			var consumed int
			var ret openRecordResult
			alert := SSL_AD_DECODE_ERROR
			if h.wait == hsReadChangeCipherSpec {
				consumed, ret, err = ssl.sslOpenChangeCipherSpec(&alert, ssl.readBuffer.data)
			} else {
				consumed, ret, err = ssl.sslOpenHandshake(&alert, ssl.readBuffer.data)
			}
			if ret == openRecordError && h.wait == hsReadServerHello {
				if peerAlert, ok := err.(*AlertError); ok && peerAlert.Remote && peerAlert.Alert == SSL_AD_HANDSHAKE_FAILURE {
					// Preserve the original alert in the read error, then append the
					// ClientHello diagnostic for this handshake call.
					err = &AlertError{Remote: true, Alert: peerAlert.Alert, Err: errors.Join(peerAlert.Err, SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO)}
				}
			}
			retry, err := ssl.handleOpenRecord(ret, consumed, alert, err)
			if err != nil {
				if err == io.EOF {
					// SSL_get_error distinguishes SSL_ERROR_ZERO_RETURN from a BIO EOF.
					if ssl.readShutdown == shutdownCloseNotify {
						return false, &AlertError{Remote: true, Alert: SSL_AD_CLOSE_NOTIFY, Err: io.ErrUnexpectedEOF}
					}
					return false, io.ErrUnexpectedEOF
				}
				return false, err
			}
			if retry {
				continue
			}
			ssl.readBuffer.discardConsumed()
		case hsX509Lookup:
			h.wait = hsOK
			return false, ErrWantX509Lookup
		case hsCertificateVerify:
			h.wait = hsOK
			return false, ErrWantCertificateVerify
		case hsEarlyDataRejected:
			return false, ErrEarlyDataRejected
		case hsEarlyReturn:
			h.wait = hsOK
			return true, nil
		case hsOK:
		default:
			return false, internalError("invalid handshake wait state")
		}
		h.wait, err = ssl.handshakeFunc(h)
		if h.wait == hsError {
			h.handshakeErr = err
			return false, err
		}
		if h.wait == hsOK {
			return false, nil
		}
	}
}
