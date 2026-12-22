// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
)

func checkDuplicateExtensions(cbs bs.CBS) bool {
	numExtensions := 0
	extensions := cbs
	for extensions.Len() > 0 {
		var typ uint16
		var extension bs.CBS
		if !extensions.GetU16(&typ) || !extensions.GetU16LengthPrefixed(&extension) {
			return false
		}
		numExtensions++
	}
	if numExtensions == 0 {
		return true
	}
	extensionTypes := make([]uint16, numExtensions)
	extensions = cbs
	for i := range extensionTypes {
		var extension bs.CBS
		if !extensions.GetU16(&extensionTypes[i]) || !extensions.GetU16LengthPrefixed(&extension) {
			return false
		}
	}
	sort.Slice(extensionTypes, func(i, j int) bool { return extensionTypes[i] < extensionTypes[j] })
	for i := 1; i < numExtensions; i++ {
		if extensionTypes[i-1] == extensionTypes[i] {
			return false
		}
	}
	return true
}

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

func parseFlagsExtension(in bs.CBS, outAlert *byte, allowUnknown bool) (uint32, error) {
	var flags bs.CBS
	if !in.GetU8LengthPrefixed(&flags) || in.Len() != 0 || flags.Len() == 0 {
		*outAlert = SSL_AD_DECODE_ERROR
		return 0, fail(*outAlert, SSL_R_DECODE_ERROR)
	}
	if flags.Data()[flags.Len()-1] == 0 {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return 0, fail(*outAlert, SSL_R_DECODE_ERROR)
	}
	if !allowUnknown && flags.Len() > 4 {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return 0, fail(*outAlert, SSL_R_UNEXPECTED_EXTENSION)
	}
	var padded [4]byte
	copy(padded[:], flags.Data())
	return binary.LittleEndian.Uint32(padded[:]), nil
}

func parseFlagsExtensionRequest(in bs.CBS, outAlert *byte) (uint32, error) {
	return parseFlagsExtension(in, outAlert, true)
}

type tlsExtension struct {
	value uint16
	// The second output holds extensions shared with ClientHelloOuter.
	// Outside ClientHelloInner both outputs point to the same CBB.
	addClientHello   func(*handshake, *bs.CBB, *bs.CBB, clientHelloType) bool
	parseServerHello func(*handshake, *byte, *bs.CBS) error
}

func forbidParseServerHello(h *handshake, outAlert *byte, contents *bs.CBS) error {
	if contents != nil {
		*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
		return fail(*outAlert, SSL_R_UNEXPECTED_EXTENSION)
	}
	return nil
}

func (h *handshake) extSNIAddClientHello(out, _ *bs.CBB, typ clientHelloType) bool {
	var hostname []byte
	if typ == clientHelloOuter {
		hostname = h.selectedECHConfig.publicName
	} else {
		if h.ssl.hostname == "" {
			return true
		}
		hostname = []byte(h.ssl.hostname)
	}
	var contents, serverNameList, name bs.CBB
	if !out.AddU16(extServerName) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&serverNameList) ||
		!serverNameList.AddU8(0) ||
		!serverNameList.AddU16LengthPrefixed(&name) ||
		!name.AddBytes(hostname) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extSNIParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil || contents.Len() == 0 {
		return nil
	}
	return decodeError("invalid SNI response")
}

func (h *handshake) extECHAddClientHello(out, _ *bs.CBB, typ clientHelloType) bool {
	if typ == clientHelloInner {
		return out.AddU16(extECH) && out.AddU16(1) && out.AddU8(echClientInner)
	}
	if len(h.echClientOuter) == 0 {
		return true
	}
	var echBody bs.CBB
	if !out.AddU16(extECH) ||
		!out.AddU16LengthPrefixed(&echBody) ||
		!echBody.AddU8(echClientOuter) ||
		!echBody.AddBytes(h.echClientOuter) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extECHParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version < TLS13 || h.ssl.echStatus == echAccepted {
		*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
		return unexpectedExtension(extECH)
	}
	if valid, err := isValidECHConfigList(*contents); !valid {
		*outAlert = SSL_AD_DECODE_ERROR
		if err != nil {
			return fail(*outAlert, err)
		}
		return decodeError("invalid ECH retry configs")
	}
	if h.ssl.echStatus == echRejected {
		h.echRetryConfigs = bytes.Clone(contents.Data())
	}
	return nil
}

func (h *handshake) extRIAddClientHello(out, _ *bs.CBB, typ clientHelloType) bool {
	if h.minVersion >= TLS13 || typ == clientHelloInner {
		return true
	}
	var contents, prevFinished bs.CBB
	if !out.AddU16(extRenegotiate) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU8LengthPrefixed(&prevFinished) ||
		!prevFinished.AddBytes(h.ssl.previousClientFinished) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) parseRenegotiationInfo(outAlert *byte, contents *bs.CBS) error {
	c := h.ssl
	if c.version >= TLS13 {
		if contents != nil {
			*outAlert = SSL_AD_ILLEGAL_PARAMETER
			return illegalParameter("renegotiation_info in TLS 1.3")
		}
		return nil
	}
	if c.initialHandshakeComplete && (contents != nil) != c.sendConnectionBinding {
		*outAlert = SSL_AD_HANDSHAKE_FAILURE
		return fail(*outAlert, SSL_R_RENEGOTIATION_MISMATCH)
	}
	if contents == nil {
		if c.options&SSL_OP_LEGACY_SERVER_CONNECT == 0 {
			*outAlert = SSL_AD_HANDSHAKE_FAILURE
			return fail(*outAlert, SSL_R_UNSAFE_LEGACY_RENEGOTIATION_DISABLED)
		}
		return nil
	}
	var binding, client, server bs.CBS
	if !contents.GetU8LengthPrefixed(&binding) || contents.Len() != 0 {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return fail(*outAlert, SSL_R_RENEGOTIATION_ENCODING_ERR)
	}
	if !binding.GetBytes(&client, len(c.previousClientFinished)) ||
		!binding.GetBytes(&server, len(c.previousServerFinished)) ||
		binding.Len() != 0 {
		*outAlert = SSL_AD_HANDSHAKE_FAILURE
		return fail(*outAlert, SSL_R_RENEGOTIATION_MISMATCH)
	}
	ok := client.MemEqual(c.previousClientFinished) && server.MemEqual(c.previousServerFinished)
	if !ok {
		*outAlert = SSL_AD_HANDSHAKE_FAILURE
		return fail(*outAlert, SSL_R_RENEGOTIATION_MISMATCH)
	}
	c.sendConnectionBinding = true
	return nil
}

func (h *handshake) extEMSAddClientHello(out, _ *bs.CBB, typ clientHelloType) bool {
	if h.minVersion >= TLS13 || typ == clientHelloInner {
		return true
	}
	if !out.AddU16(extExtendedMasterSecret) || !out.AddU16(0) {
		return false
	}
	return true
}

func (h *handshake) extEMSParseServerHello(outAlert *byte, contents *bs.CBS) error {
	c := h.ssl
	if contents != nil {
		if c.version >= TLS13 || contents.Len() != 0 {
			return decodeError("invalid extended master secret extension")
		}
		h.extendedMasterSecret = true
	}
	if c.establishedSession != nil && h.extendedMasterSecret != c.establishedSession.extendedMasterSecret {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return fail(*outAlert, SSL_R_RENEGOTIATION_EMS_MISMATCH)
	}
	return nil
}

func (h *handshake) extTicketAddClientHello(out, _ *bs.CBB, typ clientHelloType) bool {
	c := h.ssl
	if h.minVersion >= TLS13 || typ == clientHelloInner || c.GetOptions()&SSL_OP_NO_TICKET != 0 {
		return true
	}
	var ticket []byte
	if !c.initialHandshakeComplete && c.session != nil && c.session.sessionType() == sessionTicket {
		ticket = c.session.ticket
	}
	var ticketCBB bs.CBB
	if !out.AddU16(extSessionTicket) ||
		!out.AddU16LengthPrefixed(&ticketCBB) ||
		!ticketCBB.AddBytes(ticket) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extTicketParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version >= TLS13 {
		return decodeError("invalid session ticket extension")
	}
	if contents.Len() != 0 {
		return decodeError("invalid session ticket extension")
	}
	h.ticketExpected = true
	return nil
}

func (h *handshake) extSigAlgsAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	if h.maxVersion < TLS12 {
		return true
	}
	var contents, sigAlgs bs.CBB
	if !outCompressible.AddU16(extSignatureAlgorithms) ||
		!outCompressible.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&sigAlgs) {
		return false
	}
	if h.ssl.ctx.GreaseSigAlgs && !sigAlgs.AddU16(h.greaseValue(greaseSignatureAlgorithm)) {
		return false
	}
	if !h.addVerifySigAlgs(&sigAlgs) || !outCompressible.Flush() {
		return false
	}
	return true
}

const statusTypeOCSP = 1

func (h *handshake) extOCSPAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	if !h.config.EnableOCSP {
		return true
	}
	var contents bs.CBB
	if !outCompressible.AddU16(extStatusRequest) ||
		!outCompressible.AddU16LengthPrefixed(&contents) ||
		!contents.AddU8(statusTypeOCSP) ||
		!contents.AddU16(0) ||
		!contents.AddU16(0) ||
		!outCompressible.Flush() {
		return false
	}
	return true
}

func (h *handshake) extOCSPParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version >= TLS13 {
		return decodeError("invalid OCSP response")
	}
	if contents.Len() != 0 || !h.newCipher.usesCertificateAuth() {
		return decodeError("invalid OCSP response")
	}
	h.certificateStatusExpected = true
	return nil
}

func (h *handshake) extSCTAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	if !h.config.EnableSCT {
		return true
	}
	if !outCompressible.AddU16(extSCT) || !outCompressible.AddU16(0) {
		return false
	}
	return true
}

func (h *handshake) extSCTParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version >= TLS13 {
		*outAlert = SSL_AD_DECODE_ERROR
		return decodeError("invalid SCT list")
	}
	if !isSCTListValid(*contents) {
		*outAlert = SSL_AD_DECODE_ERROR
		return decodeError("invalid SCT list")
	}
	if !h.ssl.sessionReused {
		h.newSession.signedCertTimestampList = bytes.Clone(contents.Data())
	}
	return nil
}

func (h *handshake) extALPNAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	if len(h.config.alpnClientProtoList) == 0 && h.ssl.isQUIC() {
		h.handshakeErr = SSL_R_NO_APPLICATION_PROTOCOL
		return false
	}
	if len(h.config.alpnClientProtoList) == 0 || h.ssl.initialHandshakeComplete {
		return true
	}
	var contents, protoList bs.CBB
	if !outCompressible.AddU16(extALPN) ||
		!outCompressible.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&protoList) ||
		!protoList.AddBytes(h.config.alpnClientProtoList) ||
		!outCompressible.Flush() {
		return false
	}
	return true
}

func (h *handshake) extALPNParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		if h.ssl.isQUIC() {
			*outAlert = SSL_AD_NO_APPLICATION_PROTOCOL
			return fail(*outAlert, SSL_R_NO_APPLICATION_PROTOCOL)
		}
		return nil
	}
	var list, protocol bs.CBS
	if !contents.GetU16LengthPrefixed(&list) ||
		contents.Len() != 0 ||
		!list.GetU8LengthPrefixed(&protocol) ||
		protocol.Len() == 0 ||
		list.Len() != 0 {
		return decodeError("invalid ALPN response")
	}
	if !h.isALPNProtocolAllowed(protocol.Data()) {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return fail(*outAlert, SSL_R_INVALID_ALPN_PROTOCOL)
	}
	h.ssl.alpnSelected = string(protocol.Data())
	return nil
}

func isValidALPNList(in []byte) bool {
	var list bs.CBS
	list.Init(in)
	if list.Len() == 0 {
		return false
	}
	for list.Len() > 0 {
		var name bs.CBS
		if !list.GetU8LengthPrefixed(&name) || name.Len() == 0 {
			return false
		}
	}
	return true
}

func (h *handshake) isALPNProtocolAllowed(protocol []byte) bool {
	if len(h.config.alpnClientProtoList) == 0 {
		return false
	}
	return alpnListContainsProtocol(h.config.alpnClientProtoList, protocol)
}

func alpnListContainsProtocol(list, protocol []byte) bool {
	var in, candidate bs.CBS
	in.Init(list)
	for in.Len() > 0 {
		if !in.GetU8LengthPrefixed(&candidate) {
			return false
		}
		if bytes.Equal(candidate.Data(), protocol) {
			return true
		}
	}
	return false
}

func extECPointAddExtension(out *bs.CBB) bool {
	var contents, formats bs.CBB
	if !out.AddU16(extECPointFormats) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU8LengthPrefixed(&formats) ||
		!formats.AddU8(0) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extECPointAddClientHello(out, _ *bs.CBB, typ clientHelloType) bool {
	if h.minVersion >= TLS13 || typ == clientHelloInner {
		return true
	}
	return extECPointAddExtension(out)
}

func (h *handshake) extECPointParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version >= TLS13 {
		return decodeError("invalid EC point format list")
	}
	var formats bs.CBS
	if !contents.GetU8LengthPrefixed(&formats) || contents.Len() != 0 {
		return decodeError("invalid EC point format list")
	}
	if bytes.IndexByte(formats.Data(), 0) < 0 {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return illegalParameter("missing uncompressed point format")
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
		ticketAge := uint32(1000 * (now - session.time))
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

func (h *handshake) extPSKKeyExchangeModesAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	if h.maxVersion < TLS13 {
		return true
	}
	var contents, modes bs.CBB
	if !outCompressible.AddU16(extPSKKeyExchangeModes) ||
		!outCompressible.AddU16LengthPrefixed(&contents) ||
		!contents.AddU8LengthPrefixed(&modes) ||
		!modes.AddU8(1) { // SSL_PSK_DHE_KE
		return false
	}
	return outCompressible.Flush()
}

func (h *handshake) extEarlyDataAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	if h.ssl.usedHelloRetryRequest {
		return true
	}
	if !h.earlyDataOffered {
		return true
	}
	if !outCompressible.AddU16(extEarlyData) || !outCompressible.AddU16(0) || !outCompressible.Flush() {
		return false
	}
	return true
}

func (h *handshake) extEarlyDataParseServerHello(outAlert *byte, contents *bs.CBS) error {
	c := h.ssl
	if contents == nil {
		if h.earlyDataOffered && !c.usedHelloRetryRequest {
			if c.sessionReused {
				c.earlyDataReason = earlyDataPeerDeclined
			} else {
				c.earlyDataReason = earlyDataSessionNotResumed
			}
		}
		return nil
	}
	if contents.Len() != 0 {
		*outAlert = SSL_AD_DECODE_ERROR
		return decodeError("invalid early_data response")
	}
	if !c.sessionReused {
		*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
		return unexpectedExtension(extEarlyData)
	}
	c.earlyDataReason = earlyDataAccepted
	c.earlyDataAccepted = true
	return nil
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

func (h *handshake) extKeyShareAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	if h.maxVersion < TLS13 {
		return true
	}
	var contents, keyShares bs.CBB
	if !outCompressible.AddU16(extKeyShare) ||
		!outCompressible.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&keyShares) ||
		!keyShares.AddBytes(h.keyShareBytes) ||
		!outCompressible.Flush() {
		return false
	}
	return true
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

func (h *handshake) extSupportedVersionsAddClientHello(out, outCompressible *bs.CBB, typ clientHelloType) bool {
	if h.maxVersion <= TLS12 {
		return true
	}
	if h.minVersion >= TLS13 {
		out = outCompressible
	}
	var contents, versions bs.CBB
	if !out.AddU16(extSupportedVersions) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddU8LengthPrefixed(&versions) {
		return false
	}
	if h.ssl.ctx.GreaseEnabled && !versions.AddU16(h.greaseValue(greaseVersion)) {
		return false
	}
	var extraMinVersion uint16
	if typ == clientHelloInner {
		extraMinVersion = TLS13
	}
	if !h.addSupportedVersions(&versions, extraMinVersion) || !out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extCookieAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	if len(h.cookie) == 0 {
		return true
	}
	var contents, cookie bs.CBB
	if !outCompressible.AddU16(extCookie) ||
		!outCompressible.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&cookie) ||
		!cookie.AddBytes(h.cookie) ||
		!outCompressible.Flush() {
		return false
	}
	return true
}

func (h *handshake) extSupportedGroupsAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	var contents, groups bs.CBB
	if !outCompressible.AddU16(extSupportedGroups) ||
		!outCompressible.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&groups) {
		return false
	}
	if h.ssl.ctx.GreaseEnabled && !groups.AddU16(h.greaseValue(greaseGroup)) {
		return false
	}
	for _, group := range h.config.Groups {
		if isPostQuantumGroup(group) && h.maxVersion < TLS13 {
			continue
		}
		if !groups.AddU16(group) {
			return false
		}
	}
	return outCompressible.Flush()
}

func (h *handshake) extSupportedGroupsParseServerHello(outAlert *byte, contents *bs.CBS) error {
	// As in ext_supported_groups_parse_serverhello, ignore the server's hint.
	return nil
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

func (h *handshake) extServerPaddingAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	if h.config.serverPaddingRequest == nil {
		return true
	}
	var contents bs.CBB
	if !outCompressible.AddU16(extServerPadding) ||
		!outCompressible.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16(*h.config.serverPaddingRequest) ||
		!outCompressible.Flush() {
		return false
	}
	return true
}

func (h *handshake) extServerPaddingParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version < TLS13 || h.config.serverPaddingRequest == nil {
		*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
		return unexpectedExtension(extServerPadding)
	}
	if int(*h.config.serverPaddingRequest) != contents.Len() {
		*outAlert = SSL_AD_DECODE_ERROR
		return fail(*outAlert, SSL_R_DECODE_ERROR)
	}
	h.ssl.serverSentRequestedPadding = true
	return nil
}

func isValidTrustAnchorList(ids bs.CBS) bool {
	var id bs.CBS
	for ids.Len() > 0 {
		if !ids.GetU8LengthPrefixed(&id) || id.Len() == 0 {
			return false
		}
	}
	return true
}

func (h *handshake) extTrustAnchorsAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	if h.config.RequestedTrustAnchors == nil {
		return true
	}
	var contents, list bs.CBB
	if !outCompressible.AddU16(extTrustAnchors) ||
		!outCompressible.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&list) ||
		!list.AddBytes(h.config.RequestedTrustAnchors) ||
		!outCompressible.Flush() {
		return false
	}
	return true
}

func (h *handshake) extTrustAnchorsParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version < TLS13 {
		*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
		return unexpectedExtension(extTrustAnchors)
	}
	var child bs.CBS
	if !contents.GetU16LengthPrefixed(&child) ||
		child.Len() == 0 ||
		!isValidTrustAnchorList(child) ||
		contents.Len() != 0 {
		*outAlert = SSL_AD_DECODE_ERROR
		return fail(*outAlert, SSL_R_DECODE_ERROR)
	}
	h.peerAvailableTrustAnchors = bytes.Clone(child.Data())
	return nil
}

func (h *handshake) extQUICTransportParamsAddClientHelloImpl(out *bs.CBB, useLegacyCodepoint bool) bool {
	c := h.ssl
	if len(h.config.quicTransportParams) == 0 && !c.isQUIC() {
		return true
	}
	if len(h.config.quicTransportParams) == 0 || !c.isQUIC() {
		h.handshakeErr = SSL_R_QUIC_TRANSPORT_PARAMETERS_MISCONFIGURED
		return false
	}
	if useLegacyCodepoint != h.config.quicUseLegacyCodepoint {
		return true
	}
	extensionType := extQUICTransportParameters
	if h.config.quicUseLegacyCodepoint {
		extensionType = extQUICTransportParametersLegacy
	}
	var contents bs.CBB
	if !out.AddU16(extensionType) ||
		!out.AddU16LengthPrefixed(&contents) ||
		!contents.AddBytes(h.config.quicTransportParams) ||
		!out.Flush() {
		return false
	}
	return true
}

func (h *handshake) extQUICTransportParamsAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	return h.extQUICTransportParamsAddClientHelloImpl(outCompressible, false)
}

func (h *handshake) extQUICTransportParamsAddClientHelloLegacy(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	return h.extQUICTransportParamsAddClientHelloImpl(outCompressible, true)
}

func (h *handshake) extQUICTransportParamsParseServerHelloImpl(outAlert *byte, contents *bs.CBS, usedLegacyCodepoint bool) error {
	if contents == nil {
		if usedLegacyCodepoint != h.config.quicUseLegacyCodepoint {
			return nil
		}
		if !h.ssl.isQUIC() {
			return nil
		}
		// scanServerHelloExtensions queues SSL_R_MISSING_EXTENSION.
		*outAlert = SSL_AD_MISSING_EXTENSION
		return fail(*outAlert, errors.New("missing QUIC transport parameters"))
	}
	h.ssl.peerQUICTransportParams = bytes.Clone(contents.Data())
	return nil
}

func (h *handshake) extQUICTransportParamsParseServerHello(outAlert *byte, contents *bs.CBS) error {
	return h.extQUICTransportParamsParseServerHelloImpl(outAlert, contents, false)
}

func (h *handshake) extQUICTransportParamsParseServerHelloLegacy(outAlert *byte, contents *bs.CBS) error {
	return h.extQUICTransportParamsParseServerHelloImpl(outAlert, contents, true)
}

func (h *handshake) certCompressionAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	first := true
	var contents, algs bs.CBB
	for _, alg := range h.ssl.ctx.CertCompression {
		if alg.Decompress == nil {
			continue
		}
		if first && (!outCompressible.AddU16(extCertCompression) ||
			!outCompressible.AddU16LengthPrefixed(&contents) ||
			!contents.AddU8LengthPrefixed(&algs)) {
			return false
		}
		first = false
		if !algs.AddU16(alg.ID) {
			return false
		}
	}
	return first || outCompressible.Flush()
}

func (h *handshake) certCompressionParseServerHello(outAlert *byte, contents *bs.CBS) error {
	if contents == nil {
		return nil
	}
	return decodeError("invalid cert_compression response")
}

func (h *handshake) getLocalApplicationSettings(protocol string) ([]byte, bool) {
	for _, config := range h.config.alpsConfigs {
		if protocol == config.protocol {
			return config.settings, true
		}
	}
	return nil, false
}

func (h *handshake) extALPSAddClientHelloImpl(outCompressible *bs.CBB, useNewCodepoint bool) bool {
	if h.maxVersion < TLS13 ||
		len(h.config.alpnClientProtoList) == 0 ||
		len(h.config.alpsConfigs) == 0 ||
		h.ssl.initialHandshakeComplete {
		return true
	}
	if useNewCodepoint != h.config.UseNewALPSCodepoint {
		return true
	}
	extensionType := extALPSOld
	if h.config.UseNewALPSCodepoint {
		extensionType = extALPS
	}
	var contents, list, proto bs.CBB
	if !outCompressible.AddU16(extensionType) ||
		!outCompressible.AddU16LengthPrefixed(&contents) ||
		!contents.AddU16LengthPrefixed(&list) {
		return false
	}
	for _, config := range h.config.alpsConfigs {
		if !list.AddU8LengthPrefixed(&proto) || !proto.AddBytes([]byte(config.protocol)) {
			return false
		}
	}
	return outCompressible.Flush()
}

func (h *handshake) extALPSAddClientHello(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	return h.extALPSAddClientHelloImpl(outCompressible, true)
}

func (h *handshake) extALPSAddClientHelloOld(_, outCompressible *bs.CBB, _ clientHelloType) bool {
	return h.extALPSAddClientHelloImpl(outCompressible, false)
}

func (h *handshake) extALPSParseServerHelloImpl(outAlert *byte, contents *bs.CBS, typ uint16) error {
	if contents == nil {
		return nil
	}
	if h.ssl.version < TLS13 {
		*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
		return unexpectedExtension(typ)
	}
	h.newSession.peerApplicationSettings = bytes.Clone(contents.Data())
	h.newSession.hasApplicationSettings = true
	return nil
}

func (h *handshake) extALPSParseServerHello(outAlert *byte, contents *bs.CBS) error {
	return h.extALPSParseServerHelloImpl(outAlert, contents, extALPS)
}

func (h *handshake) extALPSParseServerHelloOld(outAlert *byte, contents *bs.CBS) error {
	return h.extALPSParseServerHelloImpl(outAlert, contents, extALPSOld)
}

// kExtensions. The outbound has no NPN, Channel ID, DTLS-SRTP, PAKE, raw
// public key or client CA configuration. Their slots still
// participate in the permutation and the last-extension padding decision.
var extensions = [...]tlsExtension{
	{extServerName, (*handshake).extSNIAddClientHello, (*handshake).extSNIParseServerHello},
	{extECH, (*handshake).extECHAddClientHello, (*handshake).extECHParseServerHello},
	{extExtendedMasterSecret, (*handshake).extEMSAddClientHello, (*handshake).extEMSParseServerHello},
	{extRenegotiate, (*handshake).extRIAddClientHello, (*handshake).parseRenegotiationInfo},
	{extSupportedGroups, (*handshake).extSupportedGroupsAddClientHello, (*handshake).extSupportedGroupsParseServerHello},
	{extECPointFormats, (*handshake).extECPointAddClientHello, (*handshake).extECPointParseServerHello},
	{extSessionTicket, (*handshake).extTicketAddClientHello, (*handshake).extTicketParseServerHello},
	{extALPN, (*handshake).extALPNAddClientHello, (*handshake).extALPNParseServerHello},
	{extStatusRequest, (*handshake).extOCSPAddClientHello, (*handshake).extOCSPParseServerHello},
	{extSignatureAlgorithms, (*handshake).extSigAlgsAddClientHello, forbidParseServerHello},
	{extNextProtoNeg, nil, nil},
	{extSCT, (*handshake).extSCTAddClientHello, (*handshake).extSCTParseServerHello},
	{extChannelID, nil, nil},
	{extSRTP, nil, nil},
	{extKeyShare, (*handshake).extKeyShareAddClientHello, forbidParseServerHello},
	{extPSKKeyExchangeModes, (*handshake).extPSKKeyExchangeModesAddClientHello, forbidParseServerHello},
	{extEarlyData, (*handshake).extEarlyDataAddClientHello, (*handshake).extEarlyDataParseServerHello},
	{extSupportedVersions, (*handshake).extSupportedVersionsAddClientHello, forbidParseServerHello},
	{extCookie, (*handshake).extCookieAddClientHello, forbidParseServerHello},
	{extQUICTransportParameters, (*handshake).extQUICTransportParamsAddClientHello, (*handshake).extQUICTransportParamsParseServerHello},
	{extQUICTransportParametersLegacy, (*handshake).extQUICTransportParamsAddClientHelloLegacy, (*handshake).extQUICTransportParamsParseServerHelloLegacy},
	{extCertCompression, (*handshake).certCompressionAddClientHello, (*handshake).certCompressionParseServerHello},
	{extDelegatedCredential, nil, forbidParseServerHello},
	{extALPS, (*handshake).extALPSAddClientHello, (*handshake).extALPSParseServerHello},
	{extALPSOld, (*handshake).extALPSAddClientHelloOld, (*handshake).extALPSParseServerHelloOld},
	{extCertificateAuthorities, nil, forbidParseServerHello},
	{extPAKE, nil, forbidParseServerHello},
	{extTrustAnchors, (*handshake).extTrustAnchorsAddClientHello, (*handshake).extTrustAnchorsParseServerHello},
	{extClientCertType, nil, nil},
	{extServerCertType, nil, nil},
	{extServerPadding, (*handshake).extServerPaddingAddClientHello, (*handshake).extServerPaddingParseServerHello},
}

// The sent and received masks use one bit per registry entry.
const _ uint32 = (1 << len(extensions)) - 1

func (h *handshake) setupExtensionPermutation() error {
	if !h.config.PermuteExtensions {
		return nil
	}
	var seeds [4 * (len(extensions) - 1)]byte
	if _, err := rand.Read(seeds[:]); err != nil {
		return err
	}
	p := make([]uint8, len(extensions))
	for i := range p {
		p[i] = uint8(i)
	}
	for i := len(p) - 1; i > 0; i-- {
		j := int(binary.LittleEndian.Uint32(seeds[(i-1)*4:]) % uint32(i+1))
		p[i], p[j] = p[j], p[i]
	}
	h.extensionPermutation = p
	return nil
}

func extensionFind(typ uint16) int {
	for i := range extensions {
		if extensions[i].value == typ {
			return i
		}
	}
	return -1
}

func addPaddingExtension(out *bs.CBB, typ uint16, n int) bool {
	var child bs.CBB
	if !out.AddU16(typ) || !out.AddU16LengthPrefixed(&child) || !child.AddZeros(n) {
		return false
	}
	return out.Flush()
}

func (h *handshake) addClientHelloExtensionsInner(out, outEncoded *bs.CBB) error {
	// Construct the real and encoded forms together. Only a contiguous
	// block of extensions can be replaced with ech_outer_extensions.
	var compressed, outerExtensions, exts, extsEncoded bs.CBB
	if !out.AddU16LengthPrefixed(&exts) || !outEncoded.AddU16LengthPrefixed(&extsEncoded) ||
		!compressed.Init(64) || !outerExtensions.Init(64) {
		return ERR_R_INTERNAL_ERROR
	}
	h.innerExtensionsSent = 0
	if h.ssl.ctx.GreaseEnabled {
		greaseExt := h.greaseValue(greaseExtension1)
		if !addPaddingExtension(&compressed, greaseExt, 0) || !outerExtensions.AddU16(greaseExt) {
			return ERR_R_INTERNAL_ERROR
		}
	}
	for unpermuted := range extensions {
		i := unpermuted
		if h.extensionPermutation != nil {
			i = int(h.extensionPermutation[i])
		}
		before, compressedBefore := exts.Len(), compressed.Len()
		extension := &extensions[i]
		if extension.addClientHello != nil && !extension.addClientHello(h, &exts, &compressed, clientHelloInner) {
			return errors.Join(h.handshakeErr, fmt.Errorf("%w: extension %d", SSL_R_ERROR_ADDING_EXTENSION, extension.value))
		}
		written, writtenCompressed := exts.Len()-before, compressed.Len()-compressedBefore
		if written != 0 || writtenCompressed != 0 {
			h.innerExtensionsSent |= 1 << i
		}
		if writtenCompressed != 0 && !outerExtensions.AddU16(extension.value) {
			return ERR_R_INTERNAL_ERROR
		}
	}
	if h.ssl.ctx.GreaseEnabled {
		greaseExt := h.greaseValue(greaseExtension2)
		if !addPaddingExtension(&compressed, greaseExt, 1) || !outerExtensions.AddU16(greaseExt) {
			return ERR_R_INTERNAL_ERROR
		}
	}
	if !extsEncoded.AddBytes(exts.Data()) {
		return ERR_R_INTERNAL_ERROR
	}
	if compressed.Len() != 0 {
		var extension, child bs.CBB
		if !exts.AddBytes(compressed.Data()) ||
			!extsEncoded.AddU16(extECHOuterExtensions) ||
			!extsEncoded.AddU16LengthPrefixed(&extension) ||
			!extension.AddU8LengthPrefixed(&child) ||
			!child.AddBytes(outerExtensions.Data()) ||
			!extsEncoded.Flush() {
			return ERR_R_INTERNAL_ERROR
		}
	}

	// PSK is last in both forms. Compute the binders over the real one.
	var pskLen int
	if err := h.addPreSharedKey(out, &exts, &pskLen, clientHelloInner); err != nil {
		return err
	}
	psk := out.Data()[out.Len()-pskLen:]
	if !extsEncoded.AddBytes(psk) || !outEncoded.Flush() {
		return ERR_R_INTERNAL_ERROR
	}
	return nil
}

func (h *handshake) addClientHelloExtensions(out, outEncoded *bs.CBB, typ clientHelloType) error {
	if typ == clientHelloInner {
		return h.addClientHelloExtensionsInner(out, outEncoded)
	}
	var exts bs.CBB
	if !out.AddU16LengthPrefixed(&exts) {
		return ERR_R_INTERNAL_ERROR
	}
	h.extensionsSent = 0
	if h.ssl.ctx.GreaseEnabled && !addPaddingExtension(&exts, h.greaseValue(greaseExtension1), 0) {
		return ERR_R_INTERNAL_ERROR
	}
	lastWasEmpty := false
	for unpermuted := range extensions {
		i := unpermuted
		if h.extensionPermutation != nil {
			i = int(h.extensionPermutation[i])
		}
		before := exts.Len()
		extension := &extensions[i]
		if extension.addClientHello != nil && !extension.addClientHello(h, &exts, &exts, typ) {
			return errors.Join(h.handshakeErr, fmt.Errorf("%w: extension %d", SSL_R_ERROR_ADDING_EXTENSION, extension.value))
		}
		written := exts.Len() - before
		if written != 0 {
			h.extensionsSent |= 1 << i
		}
		lastWasEmpty = written == 4
	}
	if h.ssl.ctx.GreaseEnabled {
		if !addPaddingExtension(&exts, h.greaseValue(greaseExtension2), 1) {
			return ERR_R_INTERNAL_ERROR
		}
		lastWasEmpty = false
	}
	offeringPSK := h.shouldOfferPSK(typ)
	if !offeringPSK && lastWasEmpty && !h.ssl.isQUIC() && !h.ssl.usedHelloRetryRequest {
		if !addPaddingExtension(&exts, extPadding, 1) {
			return ERR_R_INTERNAL_ERROR
		}
	}
	var pskLen int
	return h.addPreSharedKey(out, &exts, &pskLen, typ)
}

func (h *handshake) scanServerHelloExtensions(in bs.CBS, outAlert *byte) error {
	if !checkDuplicateExtensions(in) {
		*outAlert = SSL_AD_DECODE_ERROR
		return decodeError("malformed or duplicate extension")
	}
	var alert byte
	var received uint32
	for in.Len() != 0 {
		var typ uint16
		var ext bs.CBS
		if !in.GetU16(&typ) || !in.GetU16LengthPrefixed(&ext) {
			*outAlert = SSL_AD_DECODE_ERROR
			return decodeError("invalid extension list")
		}
		i := extensionFind(typ)
		if i < 0 {
			*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
			return unexpectedExtension(typ)
		}
		extension := &extensions[i]
		if h.extensionsSent&(1<<i) == 0 || extension.parseServerHello == nil {
			*outAlert = SSL_AD_UNSUPPORTED_EXTENSION
			return unexpectedExtension(typ)
		}
		received |= 1 << i
		alert = SSL_AD_DECODE_ERROR
		if err := extension.parseServerHello(h, &alert, &ext); err != nil {
			*outAlert = alert
			return fmt.Errorf("error parsing extension %d: %w: %w", typ, err, SSL_R_ERROR_PARSING_EXTENSION)
		}
	}
	for i := range extensions {
		extension := &extensions[i]
		if received&(1<<i) == 0 && extension.parseServerHello != nil {
			alert = SSL_AD_DECODE_ERROR
			if err := extension.parseServerHello(h, &alert, nil); err != nil {
				*outAlert = alert
				return fmt.Errorf("missing extension %d: %w: %w", extension.value, err, SSL_R_MISSING_EXTENSION)
			}
		}
	}
	return nil
}

func (h *handshake) checkServerHelloExtensions() error {
	if h.newSession != nil && h.newSession.hasApplicationSettings {
		if h.ssl.alpnSelected == "" {
			return h.ssl.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_NEGOTIATED_ALPS_WITHOUT_ALPN)
		}
		settings, ok := h.getLocalApplicationSettings(h.ssl.alpnSelected)
		if !ok {
			return h.ssl.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_INVALID_ALPN_PROTOCOL)
		}
		h.newSession.localApplicationSettings = bytes.Clone(settings)
	}
	return nil
}

func (h *handshake) parseServerHelloExtensions(in bs.CBS) error {
	alert := SSL_AD_DECODE_ERROR
	if err := h.scanServerHelloExtensions(in, &alert); err != nil {
		h.ssl.sendAlert(alertFatal, alert)
		return err
	}
	return h.checkServerHelloExtensions()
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

func (h *handshake) recordHandshakeHashesForChannelID() bool {
	if h.ssl.session != nil {
		return false
	}
	h.newSession.originalHandshakeHash = h.transcript.getHash()
	return h.newSession.originalHandshakeHash != nil
}

func isSCTListValid(contents bs.CBS) bool {
	var list, sct bs.CBS
	if !contents.GetU16LengthPrefixed(&list) || contents.Len() != 0 || list.Len() == 0 {
		return false
	}
	for list.Len() > 0 {
		if !list.GetU16LengthPrefixed(&sct) || sct.Len() == 0 {
			return false
		}
	}
	return true
}
