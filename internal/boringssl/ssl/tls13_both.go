// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/tls13_both.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
)

const maxKeyUpdates = 32

var helloRetryRequest = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

const (
	tls12DowngradeRandom = "DOWNGRD\x00"
	tls13DowngradeRandom = "DOWNGRD\x01"
	jdk11DowngradeRandom = "\xed\xbf\xb4\xa8\xc2\x47\x10\xff"
)

func (h *handshake) certVerifySignatureInput(out *[]byte) bool {
	var cbb bs.CBB
	if !cbb.Init(64 + 33 + 1 + 2*digest.MaxMDSize) {
		return false
	}
	for i := 0; i < 64; i++ {
		if !cbb.AddU8(0x20) {
			return false
		}
	}
	const context = "TLS 1.3, server CertificateVerify\x00"
	if !cbb.AddBytes([]byte(context)) {
		return false
	}
	contextHash := h.transcript.getHash()
	return contextHash != nil && cbb.AddBytes(contextHash) && cbb.FinishArray(out)
}

func (h *handshake) processCertificate(msg message) error {
	ssl := h.ssl
	body := msg.body
	if msg.typ == mtCompressedCertificate {
		var compressed bs.CBS
		var algID uint16
		var uncompressedLen uint32
		if !body.GetU16(&algID) ||
			!body.GetU24(&uncompressedLen) ||
			!body.GetU24LengthPrefixed(&compressed) ||
			body.Len() != 0 {
			return ssl.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
		}

		if uncompressedLen > MaxCertList {
			return ssl.sendFatal(SSL_AD_ILLEGAL_PARAMETER,
				fmt.Errorf("%w: requested=%d", SSL_R_UNCOMPRESSED_CERT_TOO_LARGE, uncompressedLen))
		}

		var decompress func(int, []byte) ([]byte, bool)
		for _, alg := range ssl.ctx.CertCompression {
			if alg.ID == algID {
				decompress = alg.Decompress
				break
			}
		}
		if decompress == nil {
			return ssl.sendFatal(SSL_AD_ILLEGAL_PARAMETER,
				fmt.Errorf("%w: alg=%d", SSL_R_UNKNOWN_CERT_COMPRESSION_ALG, algID))
		}

		decompressed, ok := decompress(int(uncompressedLen), compressed.Data())
		if !ok {
			return ssl.sendFatal(SSL_AD_DECODE_ERROR,
				fmt.Errorf("%w: alg=%d", SSL_R_CERT_DECOMPRESSION_FAILED, algID))
		}
		if len(decompressed) != int(uncompressedLen) {
			return ssl.sendFatal(SSL_AD_DECODE_ERROR,
				fmt.Errorf("%w: alg=%d got=%d expected=%d", SSL_R_CERT_DECOMPRESSION_FAILED, algID, len(decompressed), uncompressedLen))
		}
		body.Init(decompressed)
	}

	var context, certificateList bs.CBS
	if !body.GetU8LengthPrefixed(&context) || context.Len() != 0 ||
		!body.GetU24LengthPrefixed(&certificateList) || body.Len() != 0 {
		return ssl.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
	}

	// TLS_with_buffers_method uses the DER chain directly. Only the leaf
	// contributes a public key and stapled OCSP and SCT data to the session.
	var certs [][]byte
	var pkey *evp.PKey
	for certificateList.Len() > 0 {
		var certificate, extensions bs.CBS
		if !certificateList.GetU24LengthPrefixed(&certificate) ||
			!certificateList.GetU16LengthPrefixed(&extensions) ||
			certificate.Len() == 0 {
			return ssl.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_CERT_LENGTH_MISMATCH)
		}

		isFirstEntry := pkey == nil
		if isFirstEntry {
			var err error
			pkey, err = certParsePubkey(certificate)
			if err != nil {
				// TLS 1.3 appends SSL_R_DECODE_ERROR after the parse error.
				return ssl.sendFatal(SSL_AD_DECODE_ERROR, errors.Join(err, SSL_R_DECODE_ERROR))
			}
			if err := certCheckKeyUsage(certificate, keyUsageDigitalSignature); err != nil {
				return ssl.sendFatal(SSL_AD_ILLEGAL_PARAMETER, err)
			}
		}

		certs = append(certs, bytes.Clone(certificate.Data()))

		statusRequest := extension{typ: extStatusRequest, allowed: h.config.EnableOCSP}
		sct := extension{typ: extSCT, allowed: h.config.EnableSCT}
		trustAnchors := extension{typ: extTrustAnchors, allowed: isFirstEntry && h.config.RequestedTrustAnchors != nil}

		alert := SSL_AD_DECODE_ERROR
		if err := parseExtensions(extensions, &alert, false, &statusRequest, &sct, &trustAnchors); err != nil {
			ssl.sendAlert(alertFatal, alert)
			return err
		}

		if statusRequest.present {
			var statusType uint8
			var ocspResponse bs.CBS
			if !statusRequest.data.GetU8(&statusType) ||
				statusType != statusTypeOCSP ||
				!statusRequest.data.GetU24LengthPrefixed(&ocspResponse) ||
				ocspResponse.Len() == 0 || statusRequest.data.Len() != 0 {
				return ssl.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
			}

			if len(certs) == 1 {
				h.newSession.ocsp = bytes.Clone(ocspResponse.Data())
			}
		}

		if sct.present {
			if !isSCTListValid(sct.data) {
				return ssl.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_ERROR_PARSING_EXTENSION)
			}
			if len(certs) == 1 {
				h.newSession.scts = bytes.Clone(sct.data.Data())
			}
		}

		if trustAnchors.present {
			if trustAnchors.data.Len() != 0 {
				return ssl.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_ERROR_PARSING_EXTENSION)
			}
			h.peerMatchedTrustAnchor = true
		}
	}

	if pkey != nil {
		h.peerPubKey = pkey
		h.newSession.certs = certs
	}
	if !h.newSession.hasPeerCred() {
		return ssl.sendFatal(SSL_AD_CERTIFICATE_REQUIRED, SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE)
	}
	return nil
}

func (h *handshake) processCertificateVerify(msg message) error {
	if h.peerPubKey == nil {
		return ERR_R_INTERNAL_ERROR
	}

	body := msg.body
	var signature bs.CBS
	var signatureAlgorithm uint16
	if !body.GetU16(&signatureAlgorithm) || !body.GetU16LengthPrefixed(&signature) || body.Len() != 0 {
		return h.ssl.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
	}

	alert := SSL_AD_DECODE_ERROR
	if err := h.checkPeerSigAlg(&alert, signatureAlgorithm); err != nil {
		h.ssl.sendAlert(alertFatal, alert)
		return err
	}
	h.newSession.peerSignatureAlgorithm = signatureAlgorithm

	var input []byte
	if !h.certVerifySignatureInput(&input) {
		return h.ssl.sendFatal(SSL_AD_INTERNAL_ERROR, ERR_R_INTERNAL_ERROR)
	}

	if !publicKeyVerify(h.ssl.version, signature.Data(), signatureAlgorithm, h.peerPubKey, input) {
		return h.ssl.sendFatal(SSL_AD_DECRYPT_ERROR, SSL_R_BAD_SIGNATURE)
	}
	return nil
}

func (h *handshake) tls13ProcessFinished(msg message) error {
	verifyData := h.tls13FinishedMAC(true)
	if verifyData == nil {
		return ERR_R_INTERNAL_ERROR
	}
	if !msg.body.MemEqual(verifyData) {
		return h.ssl.sendFatal(SSL_AD_DECRYPT_ERROR, SSL_R_DIGEST_CHECK_FAILED)
	}
	return nil
}

func (h *handshake) tls13AddCertificate() error {
	var cbb, body, certificateList bs.CBB
	if !initMessage(&cbb, &body, mtCertificate) || !body.AddU8(0) || !body.AddU24LengthPrefixed(&certificateList) {
		return ERR_R_INTERNAL_ERROR
	}
	return h.ssl.finishAndAddMessage(&cbb)
}

func (h *handshake) tls13AddFinished() error {
	verifyData := h.tls13FinishedMAC(false)
	if verifyData == nil {
		return h.ssl.sendFatal(SSL_AD_INTERNAL_ERROR, SSL_R_DIGEST_CHECK_FAILED)
	}
	var cbb, body bs.CBB
	if !initMessage(&cbb, &body, mtFinished) || !body.AddBytes(verifyData) {
		return ERR_R_INTERNAL_ERROR
	}
	return h.ssl.finishAndAddMessage(&cbb)
}

const (
	keyUpdateNotRequested = 0
	keyUpdateRequested    = 1
)

func (c *connection) addKeyUpdate(requestType byte) error {
	if c.keyUpdatePending {
		return nil
	}
	var cbb, body bs.CBB
	if !initMessage(&cbb, &body, mtKeyUpdate) || !body.AddU8(requestType) {
		return ERR_R_INTERNAL_ERROR
	}
	if err := c.finishAndAddMessage(&cbb); err != nil {
		return err
	}
	if err := c.rotateTrafficKey(aead.Seal); err != nil {
		return err
	}
	c.keyUpdatePending = true
	return nil
}

func (c *connection) receiveKeyUpdate(msg message) error {
	body := msg.body
	var keyUpdateRequest byte
	if !body.GetU8(&keyUpdateRequest) || body.Len() != 0 ||
		(keyUpdateRequest != keyUpdateNotRequested && keyUpdateRequest != keyUpdateRequested) {
		return c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR)
	}
	if err := c.rotateTrafficKey(aead.Open); err != nil {
		return err
	}
	if keyUpdateRequest == keyUpdateRequested {

		return c.addKeyUpdate(keyUpdateNotRequested)
	}
	return nil
}

func (c *connection) tls13PostHandshake(msg message) error {
	if msg.typ == mtNewSessionTicket {
		return c.processNewSessionTicket(msg)
	}

	if msg.typ == mtKeyUpdate {
		c.keyUpdateCount++
		if c.isQUIC() || c.keyUpdateCount > maxKeyUpdates {
			return c.sendFatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_TOO_MANY_KEY_UPDATES)
		}
		return c.receiveKeyUpdate(msg)
	}

	c.keyUpdateCount = 0
	return c.sendFatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_UNEXPECTED_MESSAGE)
}
