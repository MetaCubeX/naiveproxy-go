// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/encrypted_client_hello.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"math/bits"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/curve25519"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/hpke"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/mem"
)

var supportedAEADs = [...]func() *hpke.AEAD{
	hpke.AES128GCM, hpke.AES256GCM, hpke.ChaCha20Poly1305,
}

func getECHAEAD(aeadID uint16) *hpke.AEAD {
	for _, aeadFunc := range supportedAEADs {
		aead := aeadFunc()
		if aeadID == aead.ID() {
			return aead
		}
	}
	return nil
}

func isHexComponent(in []byte) bool {
	if len(in) < 2 || in[0] != '0' || (in[1] != 'x' && in[1] != 'X') {
		return false
	}
	for _, b := range in[2:] {
		if !mem.IsXDigit(b) {
			return false
		}
	}
	return true
}

func isDecimalComponent(in []byte) bool {
	if len(in) == 0 {
		return false
	}
	for _, b := range in {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}

func isValidECHPublicName(name []byte) bool {
	if len(name) == 0 {
		return false
	}
	var last []byte
	for len(name) > 0 {
		dot := bytes.IndexByte(name, '.')
		var component []byte
		if dot < 0 {
			component = name
			last = component
			name = nil
		} else {
			component = name[:dot]
			name = name[dot+1:]
			if len(name) == 0 {
				return false
			}
		}
		if len(component) == 0 || len(component) > 63 || component[0] == '-' || component[len(component)-1] == '-' {
			return false
		}
		for _, b := range component {
			if !mem.IsAlnum(b) && b != '-' {
				return false
			}
		}
	}
	return !isHexComponent(last) && !isDecimalComponent(last)
}

func parseECHConfig(in *bs.CBS, out *echConfig, supported *bool, allExtensionsMandatory bool) error {
	var version uint16
	orig := *in
	var contents bs.CBS
	if !in.GetU16(&version) || !in.GetU16LengthPrefixed(&contents) {
		return SSL_R_DECODE_ERROR
	}
	if version != extECH {
		*supported = false
		return nil
	}
	out.raw = bytes.Clone(orig.Data()[:orig.Len()-in.Len()])
	var config, name, key, suites, exts bs.CBS
	config.Init(out.raw)
	if !config.Skip(2) || !config.GetU16LengthPrefixed(&contents) ||
		!contents.GetU8(&out.configID) || !contents.GetU16(&out.kemID) ||
		!contents.GetU16LengthPrefixed(&key) || key.Len() == 0 ||
		!contents.GetU16LengthPrefixed(&suites) || suites.Len() == 0 || suites.Len()%4 != 0 ||
		!contents.GetU8(&out.maximumNameLength) || !contents.GetU8LengthPrefixed(&name) || name.Len() == 0 ||
		!contents.GetU16LengthPrefixed(&exts) || contents.Len() != 0 {
		return SSL_R_DECODE_ERROR
	}
	if !isValidECHPublicName(name.Data()) {
		*supported = false
		return nil
	}
	out.publicKey = key.Data()
	out.publicName = name.Data()
	out.cipherSuites = suites.Data()
	hasUnknownMandatoryExtension := false
	for exts.Len() > 0 {
		var typ uint16
		var data bs.CBS
		if !exts.GetU16(&typ) || !exts.GetU16LengthPrefixed(&data) {
			return SSL_R_DECODE_ERROR
		}
		if typ&0x8000 != 0 || allExtensionsMandatory {
			hasUnknownMandatoryExtension = true
		}
	}
	*supported = !hasUnknownMandatoryExtension
	return nil
}

func isValidECHConfigList(in bs.CBS) (bool, error) {
	var list bs.CBS
	if !in.GetU16LengthPrefixed(&list) || list.Len() == 0 || in.Len() != 0 {
		return false, nil
	}
	for list.Len() > 0 {
		var config echConfig
		var supported bool
		if err := parseECHConfig(&list, &config, &supported, false); err != nil {
			return false, err
		}
	}
	return true, nil
}

func selectECHCipherSuite(outKDF **hpke.KDF, outAEAD **hpke.AEAD, cipherSuites []byte, noAESHardware bool) bool {
	var aead *hpke.AEAD
	var cbs bs.CBS
	cbs.Init(cipherSuites)
	for cbs.Len() != 0 {
		var kdfID, aeadID uint16
		if !cbs.GetU16(&kdfID) || !cbs.GetU16(&aeadID) {
			return false
		}
		candidate := getECHAEAD(aeadID)
		if kdfID != hpke.HKDFSHA256ID || candidate == nil {
			continue
		}
		if aead == nil || (noAESHardware && aeadID == hpke.ChaCha20Poly1305ID) {
			aead = candidate
		}
	}
	if aead == nil {
		return false
	}
	*outKDF = hpke.HKDFSHA256()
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
			kem := hpke.X25519HKDFSHA256()
			var kdf *hpke.KDF
			var aead *hpke.AEAD
			if supported && config.kemID == hpke.DHKEMX25519HKDFSHA256 &&
				selectECHCipherSuite(&kdf, &aead, config.cipherSuites, h.config.NoAESHardware) {
				var info bs.CBB
				const infoLabel = "tls ech\x00" // Includes the trailing NUL.
				if !info.Init(len(infoLabel)+len(config.raw)) ||
					!info.AddBytes([]byte(infoLabel)) || !info.AddBytes(config.raw) {
					return nil, ERR_R_INTERNAL_ERROR
				}

				h.echHPKECtx = new(hpke.Context)
				enc, err := h.echHPKECtx.SetupSender(kem, kdf, aead, config.publicKey, info.Data())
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

func aeadOverhead(aead *hpke.AEAD) int {
	return aead.AEAD().MaxOverhead()
}

func randomSize(min, max int) (int, error) {
	// RAND_bytes fills a size_t. Leave the unused high bytes zero on 32-bit hosts.
	var value [8]byte
	if _, err := rand.Read(value[:bits.UintSize/8]); err != nil {
		return 0, err
	}
	return int(binary.LittleEndian.Uint64(value[:])%uint64(max-min+1)) + min, nil
}

// setupECHGrease is used when the resolver has no HTTPS RR with ECHConfigList.
func (h *handshake) setupECHGrease() error {
	if h.maxVersion < TLS13 || !h.config.EnableECHGrease {
		return nil
	}
	const kdfID = hpke.HKDFSHA256ID
	aead := hpke.AES128GCM()
	if h.config.NoAESHardware {
		aead = hpke.ChaCha20Poly1305()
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
	payloadLen := 32*size + aeadOverhead(aead)
	var cbb, encCBB, payloadCBB bs.CBB
	var payload []byte
	if !cbb.Init(256) ||
		!cbb.AddU16(kdfID) ||
		!cbb.AddU16(aead.ID()) ||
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
	if !finishMessage(&cbb, &helloInner) || !h.innerTranscript.update(helloInner) {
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
	kdf := h.echHPKECtx.KDF()
	aead := h.echHPKECtx.AEAD()
	payloadLen := len(encoded) + aeadOverhead(aead)
	var encCBB, payloadCBB bs.CBB
	if !cbb.Init(256) || !cbb.AddU16(kdf.ID()) ||
		!cbb.AddU16(aead.ID()) ||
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

func (c *Conn) GetECHNameOverride() string {
	if c.hs != nil && c.echStatus == echRejected {
		return string(c.hs.selectedECHConfig.publicName)
	}
	return ""
}

// Only release retry configs after authenticating the public name and Finished.
func (c *Conn) GetECHRetryConfigs() []byte {
	if c.hs == nil || !c.hs.echAuthenticatedReject {
		return []byte{byte(extECH >> 8), byte(extECH & 0xff), 0xff, 0xff, 0xff}
	}
	return c.hs.echRetryConfigs
}

func (c *Conn) ECHAccepted() bool {
	if c.InEarlyData() {
		return c.hs.selectedECHConfig != nil
	}
	return c.echStatus == echAccepted
}
