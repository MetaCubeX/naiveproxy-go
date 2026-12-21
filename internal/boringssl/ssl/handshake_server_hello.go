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
		!body.GetBytes(&out.random, 32) ||
		!body.GetU8LengthPrefixed(&out.sessionID) ||
		out.sessionID.Len() > maxSessionIDLength ||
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

	if h.earlyDataOffered && c.version != h.earlySession.version {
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
		if c.session.version != c.version {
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
