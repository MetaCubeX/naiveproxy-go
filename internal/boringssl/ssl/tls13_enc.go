// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/tls13_enc.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"crypto/hmac"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/hkdf"
)

func (h *handshake) initKeySchedule(t *transcript, cipher *Cipher) bool {
	if !t.initHash(cipher) {
		return false
	}
	h.secret = make([]byte, t.digestLen())
	return true
}

func (h *handshake) extractToSecret(t *transcript, in []byte) {
	h.secret = hkdf.Extract(t.digest(), in, h.secret)
}

func (h *handshake) tls13InitKeySchedule(psk []byte) bool {
	if !h.initKeySchedule(&h.transcript, h.newCipher) {
		return false
	}
	h.transcript.freeBuffer()
	h.extractToSecret(&h.transcript, psk)
	return true
}

func (h *handshake) initEarlyKeySchedule(s *Session) bool {
	t := &h.transcript
	if h.selectedECHConfig != nil {
		t = &h.innerTranscript
	}
	if !h.initKeySchedule(t, s.cipher) {
		return false
	}
	h.extractToSecret(t, s.secret)
	return true
}

const tls13LabelDerived = "derived"

func (h *handshake) advanceKeySchedule(in []byte) bool {
	md := h.transcript.digest()
	context := make([]byte, digest.Size(md))
	if !digest.Digest(nil, context, nil, md) {
		return false
	}
	derived := hkdf.ExpandLabel(md, h.secret, tls13LabelDerived, context, len(h.secret))
	if derived == nil {
		return false
	}
	h.secret = derived
	h.extractToSecret(&h.transcript, in)
	return true
}

func (h *handshake) deriveSecretWithTranscript(out *[]byte, t *transcript, label string) bool {
	contextHash := t.getHash()
	if contextHash == nil {
		return false
	}
	*out = hkdf.ExpandLabel(t.digest(), h.secret, label, contextHash, t.digestLen())
	return *out != nil
}

func (h *handshake) deriveSecret(out *[]byte, label string) bool {
	return h.deriveSecretWithTranscript(out, &h.transcript, label)
}

func (c *Conn) setTrafficKey(level EncryptionLevel, direction aead.Direction, session *Session, trafficSecret []byte) error {
	version := session.sslVersion
	md := session.digest()
	var trafficAEAD aeadContext
	if c.isQUIC() {
		trafficAEAD = createPlaceholderForQUIC(session.cipher)
	} else {
		algorithm, _, _ := session.cipher.getEVPAEAD(version)
		if algorithm == nil {
			return SSL_R_CIPHER_OR_HASH_UNAVAILABLE
		}
		key := hkdf.ExpandLabel(md, trafficSecret, "key", nil, algorithm.KeyLength())
		if key == nil {
			return ERR_R_INTERNAL_ERROR
		}
		iv := hkdf.ExpandLabel(md, trafficSecret, "iv", nil, algorithm.NonceLength())
		if iv == nil {
			return ERR_R_INTERNAL_ERROR
		}
		var err error
		trafficAEAD, err = createAEAD(direction, version, session.cipher, key, nil, iv)
		if err != nil {
			return err
		}
	}

	if direction == aead.Open {
		if err := c.setReadState(level, trafficAEAD, trafficSecret); err != nil {
			return err
		}
		c.readTrafficSecret = bytes.Clone(trafficSecret)
	} else {
		if err := c.setWriteState(level, trafficAEAD, trafficSecret); err != nil {
			return err
		}
		c.writeTrafficSecret = bytes.Clone(trafficSecret)
	}
	return nil
}

const (
	tls13LabelExporter                 = "exp master"
	tls13LabelClientEarlyTraffic       = "c e traffic"
	tls13LabelClientHandshakeTraffic   = "c hs traffic"
	tls13LabelServerHandshakeTraffic   = "s hs traffic"
	tls13LabelClientApplicationTraffic = "c ap traffic"
	tls13LabelServerApplicationTraffic = "s ap traffic"
)

func (h *handshake) deriveEarlySecret() bool {
	t := &h.transcript
	if h.selectedECHConfig != nil {
		t = &h.innerTranscript
	}
	return h.deriveSecretWithTranscript(&h.earlyTrafficSecret, t, tls13LabelClientEarlyTraffic)
}

func (h *handshake) deriveHandshakeSecrets() bool {
	return h.deriveSecret(&h.clientHandshakeSecret, tls13LabelClientHandshakeTraffic) &&
		h.deriveSecret(&h.serverHandshakeSecret, tls13LabelServerHandshakeTraffic)
}

func (h *handshake) deriveApplicationSecrets() bool {
	return h.deriveSecret(&h.clientTrafficSecret0, tls13LabelClientApplicationTraffic) &&
		h.deriveSecret(&h.serverTrafficSecret0, tls13LabelServerApplicationTraffic) &&
		h.deriveSecret(&h.ssl.exporterSecret, tls13LabelExporter)
}

const tls13LabelApplicationTraffic = "traffic upd"

func (c *Conn) rotateTrafficKey(direction aead.Direction) error {
	var secret []byte
	if direction == aead.Open {
		secret = c.readTrafficSecret
	} else {
		secret = c.writeTrafficSecret
	}
	session := c.GetSession()
	secret = hkdf.ExpandLabel(session.digest(), secret, tls13LabelApplicationTraffic, nil, len(secret))
	if secret == nil {
		return ERR_R_INTERNAL_ERROR
	}
	return c.setTrafficKey(EncryptionApplication, direction, session, secret)
}

const tls13LabelResumption = "res master"

func (h *handshake) deriveResumptionSecret() bool {
	return h.deriveSecret(&h.newSession.secret, tls13LabelResumption)
}

const tls13LabelFinished = "finished"

func tls13VerifyData(md *digest.MD, secret, context []byte) []byte {
	key := hkdf.ExpandLabel(md, secret, tls13LabelFinished, nil, digest.Size(md))
	if key == nil {
		return nil
	}
	mac := hmac.New(md.HashFunc(), key)
	mac.Write(context)
	return mac.Sum(nil)
}

func (h *handshake) tls13FinishedMAC(server bool) []byte {
	secret := h.clientHandshakeSecret
	if server {
		secret = h.serverHandshakeSecret
	}
	contextHash := h.transcript.getHash()
	if contextHash == nil {
		return nil
	}
	return tls13VerifyData(h.transcript.digest(), secret, contextHash)
}

const tls13LabelResumptionPSK = "resumption"

func (s *Session) deriveSessionPSK(nonce []byte) bool {
	psk := hkdf.ExpandLabel(s.digest(), s.secret, tls13LabelResumptionPSK, nonce, len(s.secret))
	if psk == nil {
		return false
	}
	s.secret = psk
	return true
}

func (t *transcript) pskBinder(session *Session, clientHello []byte, bindersLen int) ([]byte, error) {
	md := session.digest()
	binderContext := make([]byte, digest.Size(md))
	if !digest.Digest(nil, binderContext, nil, md) {
		return nil, ERR_R_INTERNAL_ERROR
	}
	earlySecret := hkdf.Extract(md, session.secret, nil)
	binderKey := hkdf.ExpandLabel(md, earlySecret, "res binder", binderContext, digest.Size(md))
	if binderKey == nil {
		return nil, ERR_R_INTERNAL_ERROR
	}
	n := len(clientHello)
	if bindersLen < 0 || n < bindersLen || n > 0xffffff {
		return nil, ERR_R_INTERNAL_ERROR
	}
	header := [4]byte{mtClientHello, byte(n >> 16), byte(n >> 8), byte(n)}
	truncated := clientHello[:n-bindersLen]
	context := make([]byte, digest.Size(md))
	var ctx digest.Context
	if !t.copyToHashContext(&ctx, md) ||
		!ctx.Update(header[:]) || !ctx.Update(truncated) ||
		!ctx.FinalEx(context, nil) {
		return nil, ERR_R_INTERNAL_ERROR
	}
	binder := tls13VerifyData(md, binderKey, context)
	if binder == nil {
		return nil, ERR_R_INTERNAL_ERROR
	}
	return binder, nil
}

func echConfirmationSignalHelloOffset() int {
	return handshakeHeaderLength + 2 + ssl3RandomSize - echConfirmationSignalLen // Handshake header, version, random
}

// RFC 9849 sections 7.2 and 7.2.1. Fork the inner transcript and hash
// ServerHello or HelloRetryRequest with the confirmation bytes zeroed.
func echAcceptConfirmation(clientRandom []byte, t *transcript, isHRR bool, msg []byte, offset int) []byte {
	if offset < handshakeHeaderLength || len(msg)-offset < echConfirmationSignalLen {
		return nil
	}
	header := msg[:handshakeHeaderLength]
	beforeZeros := msg[handshakeHeaderLength:offset]
	afterZeros := msg[offset+echConfirmationSignalLen:]

	var context [digest.MaxMDSize]byte
	var contextLen int
	var ctx digest.Context
	if !t.copyToHashContext(&ctx, t.digest()) ||
		!ctx.Update(header) ||
		!ctx.Update(beforeZeros) ||
		!ctx.Update(tls13Zeroes[:echConfirmationSignalLen]) ||
		!ctx.Update(afterZeros) ||
		!ctx.FinalEx(context[:], &contextLen) {
		return nil
	}
	md := t.digest()
	secret := hkdf.Extract(md, clientRandom, tls13Zeroes[:t.digestLen()])
	label := "ech accept confirmation"
	if isHRR {
		label = "hrr ech accept confirmation"
	}
	return hkdf.ExpandLabel(md, secret, label, context[:contextLen], echConfirmationSignalLen)
}
