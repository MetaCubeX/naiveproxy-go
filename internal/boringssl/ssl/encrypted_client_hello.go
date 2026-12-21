// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/encrypted_client_hello.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/curve25519"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/hpke"
)

func selectECHCipherSuite(outAEAD *uint16, cipherSuites []byte, noAESHardware bool) bool {
	var aead uint16
	var cbs bs.CBS
	cbs.Init(cipherSuites)
	for cbs.Len() != 0 {
		var kdfID, aeadID uint16
		if !cbs.GetU16(&kdfID) || !cbs.GetU16(&aeadID) {
			return false
		}
		candidate := hpke.AEAD(aeadID)
		if kdfID != hpke.HKDFSHA256 || candidate == nil {
			continue
		}
		if aead == 0 || (noAESHardware && aeadID == hpke.ChaCha20Poly1305) {
			aead = aeadID
		}
	}
	if aead == 0 {
		return false
	}
	*outAEAD = aead
	return true
}

func (h *handshake) selectECHConfig() ([]byte, error) {
	if h.maxVersion < TLS13 {
		if h.config.RejectUnusableECHConfig {
			return nil, SSL_R_UNUSABLE_ECH_CONFIG_LIST
		}
		return nil, nil
	}
	if len(h.config.clientECHConfigList) != 0 {
		var cbs, child bs.CBS
		cbs.Init(h.config.clientECHConfigList)
		if !cbs.GetU16LengthPrefixed(&child) || child.Len() == 0 || cbs.Len() != 0 {
			return nil, SSL_R_INVALID_ECH_CONFIG_LIST
		}
		for child.Len() != 0 {
			var config echConfig
			var supported bool
			if err := parseECHConfig(&child, &config, &supported, false); err != nil {
				return nil, err
			}
			var aead uint16
			if supported && config.kemID == hpke.DHKEMX25519HKDFSHA256 &&
				selectECHCipherSuite(&aead, config.cipherSuites, h.config.NoAESHardware) {
				var info bs.CBB
				const infoLabel = "tls ech\x00" // Includes the trailing NUL.
				if !info.Init(len(infoLabel)+len(config.raw)) ||
					!info.AddBytes([]byte(infoLabel)) || !info.AddBytes(config.raw) {
					return nil, ERR_R_INTERNAL_ERROR
				}

				h.echHPKECtx = new(hpke.Context)
				enc, err := h.echHPKECtx.SetupSender(aead, config.publicKey, info.Data())
				if err != nil {
					return nil, err
				}
				h.innerTranscript.init()
				h.selectedECHConfig = &config
				return enc, nil
			}
		}
	}
	if h.config.RejectUnusableECHConfig && h.selectedECHConfig == nil {
		return nil, SSL_R_UNUSABLE_ECH_CONFIG_LIST
	}
	return nil, nil
}

func randomSize(min, max int) (int, error) {
	// size_t is 64 bits on the target build.
	var value [8]byte
	if _, err := rand.Read(value[:]); err != nil {
		return 0, err
	}
	return int(binary.LittleEndian.Uint64(value[:])%uint64(max-min+1)) + min, nil
}

// setupECHGrease is used when the resolver has no HTTPS RR with ECHConfigList.
func (h *handshake) setupECHGrease() error {
	if h.maxVersion < TLS13 || !h.config.EnableECHGrease {
		return nil
	}
	const kdfID = hpke.HKDFSHA256
	aeadID := uint16(hpke.AES128GCM)
	if h.config.NoAESHardware {
		aeadID = hpke.ChaCha20Poly1305
	}
	configID := h.greaseSeed[greaseECHConfigID]
	var enc [curve25519.PublicValueLen]byte
	var unused [curve25519.PrivateKeyLen]byte
	if err := curve25519.KeyPair(&enc, &unused); err != nil {
		return err
	}
	size, err := randomSize(128/32, 224/32)
	if err != nil {
		return err
	}
	payloadLen := 32*size + 16 // Both HPKE AEADs have a 16-byte tag.
	var cbb, encCBB, payloadCBB bs.CBB
	var payload []byte
	if !cbb.Init(256) ||
		!cbb.AddU16(kdfID) ||
		!cbb.AddU16(aeadID) ||
		!cbb.AddU8(configID) ||
		!cbb.AddU16LengthPrefixed(&encCBB) ||
		!encCBB.AddBytes(enc[:]) ||
		!cbb.AddU16LengthPrefixed(&payloadCBB) ||
		!payloadCBB.AddSpace(&payload, payloadLen) {
		return ERR_R_INTERNAL_ERROR
	}
	if _, err := rand.Read(payload); err != nil {
		return err
	}
	if !cbb.FinishArray(&h.echClientOuter) {
		return ERR_R_INTERNAL_ERROR
	}
	return nil
}

func (h *handshake) encryptClientHello(enc []byte) error {
	if h.selectedECHConfig == nil {
		return h.setupECHGrease()
	}

	// RFC 9849 sections 5.1 and 6.1. Only the reconstructed message, with
	// the real session ID and full extensions, enters the inner transcript.
	var cbb, encodedCBB, body bs.CBB
	var helloInner []byte
	if !initMessage(&cbb, &body, mtClientHello) || !encodedCBB.Init(256) ||
		!h.writeClientHelloWithoutExtensions(&body, clientHelloInner, false) ||
		!h.writeClientHelloWithoutExtensions(&encodedCBB, clientHelloInner, true) {
		return ERR_R_INTERNAL_ERROR
	}
	if err := h.addClientHelloExtensions(&body, &encodedCBB, clientHelloInner); err != nil {
		return err
	}
	if !cbb.FinishArray(&helloInner) || !h.innerTranscript.update(helloInner) {
		return ERR_R_INTERNAL_ERROR
	}

	paddingLen := 0
	maximumNameLength := int(h.selectedECHConfig.maximumNameLength)
	if h.ssl.hostname != "" {
		if hostnameLen := len(h.ssl.hostname); hostnameLen <= maximumNameLength {
			paddingLen = maximumNameLength - hostnameLen
		}
	} else {
		paddingLen = 9 + maximumNameLength
	}
	paddingLen += 31 - ((encodedCBB.Len() + paddingLen - 1) % 32)
	var encoded []byte
	if !encodedCBB.AddZeros(paddingLen) || !encodedCBB.FinishArray(&encoded) {
		return ERR_R_INTERNAL_ERROR
	}

	// ClientHelloOuterAAD carries a zero-filled payload of the same length.
	payloadLen := len(encoded) + h.echHPKECtx.MaxOverhead()
	var encCBB, payloadCBB bs.CBB
	if !cbb.Init(256) || !cbb.AddU16(hpke.HKDFSHA256) ||
		!cbb.AddU16(h.echHPKECtx.AEADID()) ||
		!cbb.AddU8(h.selectedECHConfig.configID) ||
		!cbb.AddU16LengthPrefixed(&encCBB) || !encCBB.AddBytes(enc) ||
		!cbb.AddU16LengthPrefixed(&payloadCBB) || !payloadCBB.AddZeros(payloadLen) ||
		!cbb.FinishArray(&h.echClientOuter) {
		return ERR_R_INTERNAL_ERROR
	}
	var aad bs.CBB
	if !aad.Init(256) || !h.writeClientHelloWithoutExtensions(&aad, clientHelloOuter, false) {
		return ERR_R_INTERNAL_ERROR
	}
	if err := h.addClientHelloExtensions(&aad, nil, clientHelloOuter); err != nil {
		return err
	}
	payload := h.echClientOuter[len(h.echClientOuter)-payloadLen:]
	n, err := h.echHPKECtx.Seal(payload, encoded, aad.Data())
	if err != nil {
		return err
	}
	if n != len(payload) {
		return ERR_R_INTERNAL_ERROR
	}
	return nil
}

func (cfg *Config) SetECHConfigList(list []byte) bool {
	if cfg == nil {
		return false
	}
	var cbs bs.CBS
	cbs.Init(list)
	if valid, _ := isValidECHConfigList(cbs); !valid {
		return false
	}
	cfg.clientECHConfigList = bytes.Clone(list)
	return true
}

func (c *connection) GetECHNameOverride() string {
	if c.hs != nil && c.echStatus == echRejected {
		return string(c.hs.selectedECHConfig.publicName)
	}
	return ""
}

// Only release retry configs after authenticating the public name and Finished.
func (c *connection) GetECHRetryConfigs() []byte {
	if c.hs == nil || !c.hs.echAuthenticatedReject {
		return []byte{byte(extECH >> 8), byte(extECH & 0xff), 0xff, 0xff, 0xff}
	}
	return c.hs.echRetryConfigs
}

func (c *connection) ECHAccepted() bool {
	if c.InEarlyData() {
		return c.hs.selectedECHConfig != nil
	}
	return c.echStatus == echAccepted
}
