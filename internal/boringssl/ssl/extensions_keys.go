// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"errors"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
)

func isPostQuantumGroup(id uint16) bool { return id == GroupX25519MLKEM768 || id == groupMLKEM1024 }

func (h *handshake) checkGroupID(groupID uint16) bool {
	if isPostQuantumGroup(groupID) && h.ssl.version < TLS13 {
		return false
	}
	if groupID == 0 {
		return false
	}
	for _, supported := range h.config.Groups {
		if supported == groupID {
			return true
		}
	}
	return false
}

var verifySignatureAlgorithms = [...]uint16{
	SignECDSAP256SHA256,
	SignRSAPSSRSAESHA256,
	SignRSAPKCS1SHA256,
	SignECDSAP384SHA384,
	SignRSAPSSRSAESHA384,
	SignRSAPKCS1SHA384,
	SignRSAPSSRSAESHA512,
	SignRSAPKCS1SHA512,
	SignRSAPKCS1SHA1,
}

func (h *handshake) verifySigAlgs() []uint16 {
	if len(h.config.VerifySigAlgs) == 0 {
		return verifySignatureAlgorithms[:]
	}
	return h.config.VerifySigAlgs
}

func (h *handshake) addVerifySigAlgs(out *bs.CBB) bool {
	for _, alg := range h.verifySigAlgs() {
		if !out.AddU16(alg) {
			return false
		}
	}
	return true
}

func (h *handshake) checkPeerSigAlg(outAlert *byte, alg uint16) error {
	var found bool
	for _, id := range h.verifySigAlgs() {
		if id == alg {
			found = true
			break
		}
	}
	if !found || !pkeySupportsAlgorithm(h.ssl.version, h.peerPubKey, alg) {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return fail(*outAlert, SSL_R_WRONG_SIGNATURE_TYPE)
	}
	return nil
}

func (h *handshake) setupPreSharedKeys() {
	if h.maxVersion < TLS13 {
		return
	}
	// This client configures resumption sessions, with no imported PSK credentials.
	if s := h.ssl.session; s != nil && s.sessionType() == sessionPSK {
		h.preSharedKeys = append(h.preSharedKeys, s)
	}
}

func (h *handshake) shouldOfferPSK(typ clientHelloType) bool {
	return h.maxVersion >= TLS13 && len(h.preSharedKeys) != 0 && typ != clientHelloOuter
}

func (h *handshake) addPreSharedKey(out, exts *bs.CBB, outPSKLen *int, typ clientHelloType) error {
	if !h.shouldOfferPSK(typ) {
		*outPSKLen = 0
		if exts.Len() == 0 {
			out.DiscardChild()
		}
		if !out.Flush() {
			return ERR_R_INTERNAL_ERROR
		}
		return nil
	}

	before := exts.Len()
	var contents, identities, identity, binders, binder bs.CBB
	if !exts.AddU16(extPreSharedKey) ||
		!exts.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&identities) {
		return ERR_R_INTERNAL_ERROR
	}
	for _, session := range h.preSharedKeys {
		now := uint64(h.ssl.ctx.getCurrentTime().Unix())
		ticketAge := uint32(1000 * (now - session.created))
		obfuscatedAge := ticketAge + session.ticketAgeAdd
		if !identities.AddU16LengthPrefixed(&identity) ||
			!identity.AddBytes(session.ticket) ||
			!identities.AddU32(obfuscatedAge) {
			return ERR_R_INTERNAL_ERROR
		}
	}
	if !contents.AddU16LengthPrefixed(&binders) {
		return ERR_R_INTERNAL_ERROR
	}
	for _, session := range h.preSharedKeys {
		binderLen := digest.Size(session.digest())
		if !binders.AddU8LengthPrefixed(&binder) || !binder.AddZeros(binderLen) {
			return errors.New("TLS: reserving PSK binder")
		}
	}
	if !binders.Flush() {
		return ERR_R_INTERNAL_ERROR
	}
	bindersLen := binders.Len()
	if !exts.Flush() {
		return ERR_R_INTERNAL_ERROR
	}
	*outPSKLen = exts.Len() - before
	if !out.Flush() {
		return ERR_R_INTERNAL_ERROR
	}

	clientHello := out.Data()
	remaining := clientHello[len(clientHello)-bindersLen:]
	tr := &h.transcript
	if typ == clientHelloInner {
		tr = &h.innerTranscript
	}
	for _, session := range h.preSharedKeys {
		remaining = remaining[1:]
		value, err := tr.pskBinder(session, clientHello, 2+bindersLen)
		if err != nil {
			return err
		}
		copy(remaining, value)
		remaining = remaining[len(value):]
	}
	return nil
}

func (h *handshake) parseServerPreSharedKey(outAlert *byte, contents *bs.CBS) (*Session, error) {
	var selected uint16
	if !contents.GetU16(&selected) || contents.Len() != 0 {
		*outAlert = SSL_AD_DECODE_ERROR
		return nil, fail(*outAlert, SSL_R_DECODE_ERROR)
	}
	if int(selected) >= len(h.preSharedKeys) {
		*outAlert = SSL_AD_UNKNOWN_PSK_IDENTITY
		return nil, fail(*outAlert, SSL_R_PSK_IDENTITY_NOT_FOUND)
	}
	return h.preSharedKeys[selected], nil
}

func (h *handshake) setupKeyShares(override uint16) error {
	h.keyShares = nil
	h.keyShareBytes = nil
	if h.maxVersion < TLS13 {
		return nil
	}
	groups := h.config.Groups
	if len(groups) == 0 {
		return SSL_R_NO_GROUPS_SPECIFIED
	}
	var selected []uint16
	if override != 0 {
		selected = []uint16{override}
	}
	if selected == nil && h.config.KeyShares != nil {
		selected = h.config.KeyShares
	}
	var defaultKeyShares [2]uint16
	if selected == nil {
		defaultKeyShares[0] = groups[0]
		selected = defaultKeyShares[:1]
		for _, id := range groups[1:] {
			if isPostQuantumGroup(defaultKeyShares[0]) == isPostQuantumGroup(id) {
				continue
			}
			selected = append(selected, id)
			break
		}
	}
	var cbb, keyExchange bs.CBB
	if !cbb.Init(64) {
		return ERR_R_INTERNAL_ERROR
	}
	if override == 0 && h.ssl.ctx.GreaseEnabled {
		if !cbb.AddU16(h.greaseValue(greaseGroup)) || !cbb.AddU16(1) || !cbb.AddU8(0) {
			return ERR_R_INTERNAL_ERROR
		}
	}
	for _, id := range selected {
		k := createKeyShare(id)
		if k == nil || !cbb.AddU16(id) || !cbb.AddU16LengthPrefixed(&keyExchange) {
			return errors.New("TLS: invalid key share selection")
		}
		if err := k.generate(&keyExchange); err != nil {
			return err
		}
		h.keyShares = append(h.keyShares, k)
	}
	if !cbb.FinishArray(&h.keyShareBytes) {
		return ERR_R_INTERNAL_ERROR
	}
	return nil
}

func (h *handshake) parseServerKeyShare(outAlert *byte, contents *bs.CBS) ([]byte, error) {
	var id uint16
	var ciphertext bs.CBS
	if !contents.GetU16(&id) || !contents.GetU16LengthPrefixed(&ciphertext) || contents.Len() != 0 {
		*outAlert = SSL_AD_DECODE_ERROR
		return nil, fail(*outAlert, SSL_R_DECODE_ERROR)
	}
	var selected keyShare
	for _, k := range h.keyShares {
		if k.groupID() == id {
			selected = k
			break
		}
	}
	if selected == nil {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return nil, fail(*outAlert, SSL_R_WRONG_CURVE)
	}
	secret, err := selected.decap(outAlert, ciphertext.Data())
	if err != nil {
		// The ServerHello wrapper overwrites the lower layer's alert.
		*outAlert = SSL_AD_INTERNAL_ERROR
		return nil, fail(*outAlert, err)
	}
	h.newSession.groupID = id
	h.keyShares = nil
	return secret, nil
}

func parseU16Array(in bs.CBS, out *[]uint16) error {
	if in.Len()&1 != 0 {
		return SSL_R_DECODE_ERROR
	}
	ret := make([]uint16, in.Len()/2)
	for i := range ret {
		if !in.GetU16(&ret[i]) {
			return ERR_R_INTERNAL_ERROR
		}
	}
	*out = ret
	return nil
}

func (h *handshake) parsePeerSigAlgs(in bs.CBS) error {
	if h.ssl.version < TLS12 {
		return nil
	}
	if in.Len() == 0 {
		return errors.New("TLS: empty peer signature algorithm list")
	}
	return parseU16Array(in, &h.peerSigAlgs)
}
