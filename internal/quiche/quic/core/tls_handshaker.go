// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/tls_handshaker.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"context"
	"fmt"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type tlsHandshaker struct {
	proofVerifyCallback            *proofVerifierCallbackImpl
	verifyResult                   error
	certVerifyTLSAlert             byte
	expectedSSLError               error
	isConnectionClosed             bool
	session                        *Session
	parserError                    *ConnectionError
	latestReadSecret               []byte
	latestWriteSecret              []byte
	oneRTTReadHeaderProtectionKey  []byte
	oneRTTWriteHeaderProtectionKey []byte
	lastTLSAlert                   *tlsAlert

	// TlsHandshaker::GetCipher is virtual and normally reads the current SSL session.
	getCipher func() *ssl.Cipher
}

// ProofVerifierCallbackImpl resumes TLS on the same sequence as VerifyCert.
type proofVerifierCallbackImpl struct {
	parent *TLSClientHandshaker
	stop   func()
}

func (c *proofVerifierCallbackImpl) run(result error) {
	h := c.parent
	if h == nil {
		return
	}
	h.verifyResult = result
	h.expectedSSLError = ssl.ErrWantRead
	h.proofVerifyCallback = nil
	c.parent, c.stop = nil, nil
	h.AdvanceHandshake()
}

func (c *proofVerifierCallbackImpl) cancel() {
	c.parent = nil
	c.stop()
	c.stop = nil
}

func (h *tlsHandshaker) construct(session *Session) {
	h.verifyResult = ssl.ErrWantCertificateVerify
	h.certVerifyTLSAlert = ssl.SSL_AD_CERTIFICATE_UNKNOWN
	h.expectedSSLError = ssl.ErrWantRead
	h.session = session
}

func (h *tlsHandshaker) destroy() {
	if h.proofVerifyCallback != nil {
		h.proofVerifyCallback.cancel()
	}
	*h = tlsHandshaker{}
}

// ProcessInput reports whether BoringSSL accepted this region. A failure
// inside AdvanceHandshake closes the connection but still consumes the input.
func (h *TLSClientHandshaker) ProcessInput(input []byte, level encryptionLevel) bool {
	if h.parserError != nil {
		return false
	}
	if err := h.SSL.ProvideQUICData(boringEncryptionLevel(level), input); err != nil {
		h.parserError = newConnectionCloseFrame(qInvalidCryptoMessageType, 0, "TLS stack failed to receive data", 0)
		h.parserError.cause = err
		return false
	}
	h.AdvanceHandshake()
	return true
}

func (h *TLSClientHandshaker) AdvanceHandshake() {
	if h.isConnectionClosed {
		return
	}
	if h.oneRTTKeysAvailable() {
		h.processPostHandshakeMessage()
		return
	}

	h.lastTLSAlert = nil
	err := h.SSL.Handshake()
	if h.isConnectionClosed {
		return
	}
	// The first success may leave an already supplied ServerHello unread.
	if err == nil && h.SSL.InEarlyData() {
		h.onEnterEarlyData()
		err = h.SSL.Handshake()
		if h.isConnectionClosed {
			return
		}
		if err == nil && h.SSL.InEarlyData() {
			h.closeConnection(qHandshakeFailed, 0, "TLS handshake failed: Still in early data after retry", nil)
			return
		}
	}
	if err == nil {
		h.finishHandshake()
		return
	}
	if err == ssl.ErrWantX509Lookup {
		return
	}
	if err == h.expectedSSLError {
		return
	}
	if h.shouldCloseConnectionOnUnexpectedError(err) && !h.isConnectionClosed {
		// The Go BoringSSL port returns the error stack with the call.
		if alert := h.lastTLSAlert; alert != nil {
			details := fmt.Sprintf("TLS handshake failure (%s) %d: %s. SSLErrorStack:%s", alert.level, alert.desc, ssl.AlertDescStringLong(int(alert.desc)), err)
			h.closeConnection(tlsAlertToQuicErrorCode(alert.desc), 0x100+uint64(alert.desc), details, err)
		} else {
			h.closeConnection(qHandshakeFailed, 0, "TLS handshake failed. SSLErrorStack:"+err.Error(), err)
		}
	}
}

func (h *tlsHandshaker) closeConnection(code QuicErrorCode, ietfError uint64, reason string, cause error) {
	frame := newConnectionCloseFrame(code, ietfError, reason, 0)
	frame.cause = cause
	h.session.cryptoStream.onUnrecoverableCryptoError(frame)
	h.isConnectionClosed = true
}

func (h *tlsHandshaker) onConnectionClosed() {
	h.isConnectionClosed = true
}

func (h *TLSClientHandshaker) bufferSizeLimitForLevel(level encryptionLevel) uint64 {
	if level != application && h.SSL != nil && !h.SSL.InInit() {
		return 0
	}
	return uint64(ssl.QUICMaxHandshakeFlightLen(boringEncryptionLevel(level)))
}

func (*tlsHandshaker) prf(cipher *ssl.Cipher) *digest.MD {
	return cipher.HandshakeDigest()
}

// ErrWantCertificateVerify represents ssl_verify_retry. BoringSSL calls back
// into VerifyCert on each retry, including while the verifier is still busy.
func (h *TLSClientHandshaker) verifyCert(ctx context.Context, outAlert *byte) error {
	if h.verifyResult != ssl.ErrWantCertificateVerify || h.expectedSSLError == ssl.ErrWantCertificateVerify {
		result := h.verifyResult
		h.verifyResult = ssl.ErrWantCertificateVerify
		*outAlert = h.certVerifyTLSAlert
		return result
	}
	certs := h.SSL.Get0PeerCertificates()
	if certs == nil {
		*outAlert = ssl.SSL_AD_INTERNAL_ERROR
		return ssl.SSL_R_CERTIFICATE_VERIFY_FAILED
	}
	callback := &proofVerifierCallbackImpl{parent: h}
	h.certVerifyTLSAlert = *outAlert
	stop, result := h.verifyCertChain(ctx, certs, &h.certVerifyTLSAlert, callback.run)
	switch result {
	case nil:
		return nil
	case base.ERR_IO_PENDING:
		callback.stop = stop
		h.proofVerifyCallback = callback
		h.expectedSSLError = ssl.ErrWantCertificateVerify
		return ssl.ErrWantCertificateVerify
	default:
		*outAlert = h.certVerifyTLSAlert
		return result
	}
}

func (h *tlsHandshaker) setWriteSecret(level encryptionLevel, cipher *ssl.Cipher, writeSecret []byte) {
	encrypter, err := createFromCipherSuite(cipher.ID())
	if err != nil {
		h.closeConnection(qHandshakeFailed, 0, "Failed to install QUIC write secret", err)
		return
	}
	prf := h.prf(cipher)
	if err := setKeyAndIV(prf, writeSecret, encrypter); err != nil {
		h.closeConnection(qHandshakeFailed, 0, "Failed to install QUIC write secret", err)
		return
	}
	headerProtectionKey := generateHeaderProtectionKey(prf, writeSecret, encrypter.getKeySize())
	if err := encrypter.setHeaderProtectionKey(headerProtectionKey); err != nil {
		h.closeConnection(qHandshakeFailed, 0, "Failed to install QUIC write secret", err)
		return
	}
	if level == application {
		h.latestWriteSecret = bytes.Clone(writeSecret)
		h.oneRTTWriteHeaderProtectionKey = headerProtectionKey
	}

	h.session.onNewEncryptionKeyAvailable(level, encrypter)
}

func (h *tlsHandshaker) setReadSecret(level encryptionLevel, cipher *ssl.Cipher, readSecret []byte) bool {
	if h.isConnectionClosed {
		return false
	}
	decrypter, err := createFromCipherSuite(cipher.ID())
	if err != nil {
		return false
	}
	prf := h.prf(cipher)
	if err := setKeyAndIV(prf, readSecret, decrypter); err != nil {
		return false
	}
	headerProtectionKey := generateHeaderProtectionKey(prf, readSecret, decrypter.getKeySize())
	if err := decrypter.setHeaderProtectionKey(headerProtectionKey); err != nil {
		return false
	}
	if level == application {
		h.latestReadSecret = bytes.Clone(readSecret)
		h.oneRTTReadHeaderProtectionKey = headerProtectionKey
	}

	return h.session.onNewDecryptionKeyAvailable(level, decrypter)
}

// Header protection does not change during a 1-RTT key update.
func (h *tlsHandshaker) advanceKeysAndCreateCurrentOneRTTDecrypter() *quicCrypter {
	if len(h.latestReadSecret) == 0 || len(h.latestWriteSecret) == 0 ||
		len(h.oneRTTReadHeaderProtectionKey) == 0 || len(h.oneRTTWriteHeaderProtectionKey) == 0 {
		h.closeConnection(qInternalError, 0, "1-RTT secret(s) not set yet.", nil)
		return nil
	}
	cipher := h.getCipher()
	if cipher == nil {
		h.closeConnection(qInternalError, 0, "1-RTT cipher not set yet.", nil)
		return nil
	}
	prf := h.prf(cipher)
	h.latestReadSecret = generateNextKeyPhaseSecret(prf, h.latestReadSecret)
	h.latestWriteSecret = generateNextKeyPhaseSecret(prf, h.latestWriteSecret)
	decrypter, err := createFromCipherSuite(cipher.ID())
	if err != nil {
		return nil
	}
	if err := setKeyAndIV(prf, h.latestReadSecret, decrypter); err != nil {
		return nil
	}
	if err := decrypter.setHeaderProtectionKey(h.oneRTTReadHeaderProtectionKey); err != nil {
		return nil
	}
	return decrypter
}

func (h *tlsHandshaker) createCurrentOneRTTEncrypter() *quicCrypter {
	if len(h.latestWriteSecret) == 0 || len(h.oneRTTWriteHeaderProtectionKey) == 0 {
		h.closeConnection(qInternalError, 0, "1-RTT write secret not set yet.", nil)
		return nil
	}
	cipher := h.getCipher()
	if cipher == nil {
		h.closeConnection(qInternalError, 0, "1-RTT cipher not set yet.", nil)
		return nil
	}
	encrypter, err := createFromCipherSuite(cipher.ID())
	if err != nil {
		return nil
	}
	if err := setKeyAndIV(h.prf(cipher), h.latestWriteSecret, encrypter); err != nil {
		return nil
	}
	if err := encrypter.setHeaderProtectionKey(h.oneRTTWriteHeaderProtectionKey); err != nil {
		return nil
	}
	return encrypter
}

func (h *tlsHandshaker) writeMessage(level encryptionLevel, data []byte) {
	h.session.cryptoStream.writeCryptoData(level, data)
}

func (*tlsHandshaker) flushFlight() {}

type tlsAlert struct {
	level encryptionLevel
	desc  uint8
}

func (h *tlsHandshaker) sendAlert(level encryptionLevel, desc uint8) {
	h.lastTLSAlert = &tlsAlert{level: level, desc: desc}
}
