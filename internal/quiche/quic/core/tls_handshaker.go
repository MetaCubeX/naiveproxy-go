// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/tls_handshaker.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"context"
	"fmt"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
)

// The numeric values of Handshake and ZeroRTT differ in QUICHE and
// BoringSSL. Do not convert encryption levels with a cast.
func quicLevel(l ssl.EncryptionLevel) encryptionLevel {
	switch l {
	case ssl.EncryptionInitial:
		return initial
	case ssl.EncryptionEarlyData:
		return earlyData
	case ssl.EncryptionHandshake:
		return handshake
	case ssl.EncryptionApplication:
		return application
	}
	return initial
}

func boringLevel(l encryptionLevel) ssl.EncryptionLevel {
	switch l {
	case initial:
		return ssl.EncryptionInitial
	case earlyData:
		return ssl.EncryptionEarlyData
	case handshake:
		return ssl.EncryptionHandshake
	case application:
		return ssl.EncryptionApplication
	}
	return ssl.EncryptionInitial
}

// The callback may be delivered before VerifyCertChain returns. Queue only
// the result and resume BoringSSL on the session's packet processing sequence.
func (h *TLSClientHandshaker) runProofVerifierCallback(result error) error {
	if h.proofVerifyCallback == nil {
		return nil
	}
	h.verifyResult = result
	h.expectedSSLError = ssl.ErrWantRead
	h.proofVerifyCallback = nil
	h.proofVerifyCancel()
	h.proofVerifyCancel = nil
	return h.advanceHandshake()
}

// ErrWantCertificateVerify represents ssl_verify_retry. BoringSSL calls back
// into VerifyCert on each retry, including while the verifier is still busy.
func (h *TLSClientHandshaker) verifyCert(ctx context.Context, chain [][]byte, ocsp, scts []byte) error {
	if h.verifyResult != ssl.ErrWantCertificateVerify || h.expectedSSLError == ssl.ErrWantCertificateVerify {
		result := h.verifyResult
		h.verifyResult = ssl.ErrWantCertificateVerify
		return result
	}
	h.matchedTrustAnchorID = h.PeerMatchedTrustAnchor()
	// BoringSSL has already checked the chain and supplied the OCSP and SCT
	// bytes. A pending verifier takes its own copy before returning.
	pending, cancel := context.WithCancel(ctx)
	completed := make(chan error, 1)
	result := h.proofVerifier(pending, chain, ocsp, scts, func(err error) {
		select {
		case completed <- err:
			h.session.signal()
		case <-pending.Done():
		}
	})
	switch result {
	case nil:
		cancel()
		return nil
	case ssl.ErrWantCertificateVerify:
		h.proofVerifyCallback = completed
		h.proofVerifyCancel = cancel
		h.expectedSSLError = ssl.ErrWantCertificateVerify
		return ssl.ErrWantCertificateVerify
	default:
		cancel()
		return result
	}
}

func (h *TLSClientHandshaker) setWriteSecret(level encryptionLevel, suite uint16, writeSecret []byte) error {
	encrypter, err := createFromCipherSuite(suite)
	if err != nil {
		return err
	}
	if err := encrypter.setKeyAndIV(writeSecret); err != nil {
		return err
	}
	headerProtectionKey := encrypter.generateHeaderProtectionKey(writeSecret)
	if err := encrypter.setHeaderProtectionKey(headerProtectionKey); err != nil {
		return err
	}
	if level == application {
		h.latestWriteSecret = bytes.Clone(writeSecret)
		h.oneRTTWriteHeaderProtectionKey = headerProtectionKey
	}

	return h.session.onNewEncryptionKeyAvailable(level, encrypter)
}

func (h *TLSClientHandshaker) SetReadSecret(sslLevel ssl.EncryptionLevel, suite uint16, readSecret []byte) error {
	if h.session.err != nil {
		return h.session.err
	}
	level := quicLevel(sslLevel)
	decrypter, err := createFromCipherSuite(suite)
	if err != nil {
		return err
	}
	if err := decrypter.setKeyAndIV(readSecret); err != nil {
		return err
	}
	headerProtectionKey := decrypter.generateHeaderProtectionKey(readSecret)
	if err := decrypter.setHeaderProtectionKey(headerProtectionKey); err != nil {
		return err
	}
	if level == application {
		h.latestReadSecret = bytes.Clone(readSecret)
		h.oneRTTReadHeaderProtectionKey = headerProtectionKey
	}

	return h.session.onNewDecryptionKeyAvailable(level, decrypter)
}

// Header protection does not change during a 1-RTT key update.
func (h *TLSClientHandshaker) advanceKeysAndCreateCurrentOneRTTDecrypter() *packetCrypter {
	if len(h.latestReadSecret) == 0 || len(h.latestWriteSecret) == 0 ||
		len(h.oneRTTReadHeaderProtectionKey) == 0 || len(h.oneRTTWriteHeaderProtectionKey) == 0 {
		h.session.fail(newConnectionCloseFrame(qInternalError, 0, "1-RTT secret(s) not set yet.", 0), false)
		return nil
	}
	cipher := h.session.framer.decrypter[application]
	h.latestReadSecret = cipher.generateNextKeyPhaseSecret(h.latestReadSecret)
	h.latestWriteSecret = cipher.generateNextKeyPhaseSecret(h.latestWriteSecret)
	decrypter, err := createFromCipherSuite(cipher.suite)
	if err != nil {
		return nil
	}
	if err := decrypter.setKeyAndIV(h.latestReadSecret); err != nil {
		return nil
	}
	if err := decrypter.setHeaderProtectionKey(h.oneRTTReadHeaderProtectionKey); err != nil {
		return nil
	}
	return decrypter
}

func (h *TLSClientHandshaker) createCurrentOneRTTEncrypter() *packetCrypter {
	if len(h.latestWriteSecret) == 0 || len(h.oneRTTWriteHeaderProtectionKey) == 0 {
		h.session.fail(newConnectionCloseFrame(qInternalError, 0, "1-RTT write secret not set yet.", 0), false)
		return nil
	}
	cipher := h.session.framer.encrypter[application]
	encrypter, err := createFromCipherSuite(cipher.suite)
	if err != nil {
		return nil
	}
	if err := encrypter.setKeyAndIV(h.latestWriteSecret); err != nil {
		return nil
	}
	if err := encrypter.setHeaderProtectionKey(h.oneRTTWriteHeaderProtectionKey); err != nil {
		return nil
	}
	return encrypter
}

func (h *TLSClientHandshaker) AddHandshakeData(level ssl.EncryptionLevel, data []byte) error {
	l := quicLevel(level)
	if l == handshake && h.state < handshakeProcessed {
		h.state = handshakeProcessed
	}
	return h.session.cryptoStream.writeCryptoData(l, data)
}

// TlsHandshaker::FlushFlight is empty. TlsConnection::FlushFlightCallback
// reports success to BoringSSL.
func (h *TLSClientHandshaker) FlushFlight() error { return nil }

type tlsAlert struct {
	level encryptionLevel
	desc  uint8
}

func (h *TLSClientHandshaker) SendAlert(level ssl.EncryptionLevel, alert uint8) error {
	h.lastTLSAlert = &tlsAlert{level: quicLevel(level), desc: alert}
	return nil
}

// HandleData is TlsHandshaker::ProcessInput. The level is already converted
// to BoringSSL's enum at the QUIC callback boundary.
func (h *TLSClientHandshaker) HandleData(level ssl.EncryptionLevel, data []byte) error {
	if h.parserError != nil {
		return h.parserError
	}
	if err := h.ProvideQUICData(level, data); err != nil {
		h.parserError = newConnectionCloseFrame(qInvalidCryptoMessageType, 0, "TLS stack failed to receive data", 0)
		h.parserError.cause = err
		return h.parserError
	}
	return h.advanceHandshake()
}

func (h *TLSClientHandshaker) advanceHandshake() error {
	if h.session != nil && h.session.err != nil {
		return h.session.err
	}
	if h.oneRTTKeysAvailable() {
		return h.processPostHandshakeMessage()
	}
	h.lastTLSAlert = nil
	err := h.DoHandshake()
	if h.session != nil && h.session.err != nil {
		return h.session.err
	}
	// An early success can leave an already supplied ServerHello unread.
	// Retry once. WANT_READ while still in early data is the usual result.
	if err == nil && h.InEarlyData() {
		if err := h.onEnterEarlyData(); err != nil {
			return err
		}
		err = h.DoHandshake()
		if h.session != nil && h.session.err != nil {
			return h.session.err
		}
		if err == nil && h.InEarlyData() {
			return newConnectionCloseFrame(qHandshakeFailed, 0, "TLS handshake failed: Still in early data after retry", 0)
		}
	}
	if err == nil {
		return h.finishHandshake()
	}
	if err == h.expectedSSLError {
		return nil
	}
	// TlsClientHandshaker::ShouldCloseConnectionOnUnexpectedError resumes
	// the handshake only after the transport has dealt with rejected data.
	if err == ssl.ErrEarlyDataRejected {
		return h.handleZeroRTTReject()
	}
	return h.tlsError(err)
}

// The Go BoringSSL port returns an error instead of a thread-local stack.
func (h *TLSClientHandshaker) tlsError(err error) error {
	var e *ConnectionError
	if alert := h.lastTLSAlert; alert != nil {
		details := fmt.Sprintf("TLS handshake failure (%s) %d: %s. SSLErrorStack:%s", alert.level, alert.desc, ssl.AlertDescStringLong(alert.desc), err)
		e = newConnectionCloseFrame(tlsAlertToQuicErrorCode(alert.desc), 0x100+uint64(alert.desc), details, 0)
	} else {
		e = newConnectionCloseFrame(qHandshakeFailed, 0, "TLS handshake failed. SSLErrorStack:"+err.Error(), 0)
	}
	e.cause = err
	return e
}

func (h *TLSClientHandshaker) bufferSizeLimitForLevel(level encryptionLevel) uint64 {
	if level != application && h.QUICConn != nil && !h.InInit() {
		return 0
	}
	return uint64(ssl.QUICMaxHandshakeFlightLen(boringLevel(level)))
}
