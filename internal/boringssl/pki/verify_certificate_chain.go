// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/verify_certificate_chain.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"sort"
	"strconv"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

type KeyPurpose int

const (
	AnyEKU KeyPurpose = iota
	ServerAuth
	ClientAuth
	ServerAuthStrict
	ServerAuthStrictLeaf
	ClientAuthStrict
	ClientAuthStrictLeaf
	RcsMlsClientAuth
	C2PATimestamping
	C2PAManifest
)

func isHandledCriticalExtension(extension ParsedExtension) bool {
	if extension.OID.Equal(der.Input(kBasicConstraintsOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kKeyUsageOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kExtKeyUsageOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kNameConstraintsOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kSubjectAltNameOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kCertificatePoliciesOid)) {
		var unusedPolicies []der.Input
		var unusedErrors CertErrors
		return ParseCertificatePoliciesExtensionOids(extension.Value, true, &unusedPolicies, &unusedErrors)
	}
	if extension.OID.Equal(der.Input(kPolicyMappingsOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kPolicyConstraintsOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kInhibitAnyPolicyOid)) {
		return true
	}
	return false
}

func verifyNoUnconsumedCriticalExtensions(cert *ParsedCertificate, errors *CertErrors,
	allowPrecertificate bool, keyPurpose KeyPurpose) {
	// Preserve the iteration order of the DER-keyed std::map.
	keys := make([]string, 0, len(cert.Extensions))
	for oid := range cert.Extensions {
		keys = append(keys, oid)
	}
	sort.Strings(keys)
	for _, key := range keys {
		extension := cert.Extensions[key]
		if extension.Critical {
			if keyPurpose == RcsMlsClientAuth {
				if extension.OID.Equal(der.Input(kRcsMlsParticipantInformation)) ||
					extension.OID.Equal(der.Input(kRcsMlsAcsParticipantInformation)) {
					continue
				}
			}
			if allowPrecertificate && extension.OID.Equal(der.Input(kCtPoisonOid)) {
				continue
			}
			if extension.OID.Equal(der.Input(kMSApplicationPoliciesOid)) && cert.HasExtendedKeyUsage {
				continue
			}
			if !isHandledCriticalExtension(extension) {
				errors.AddError(kUnconsumedCriticalExtension,
					CreateCertErrorParams2Der("oid", extension.OID, "value", extension.Value))
			}
		}
	}
}

func isSelfIssued(cert *ParsedCertificate) bool {
	return cert.NormalizedSubject == cert.NormalizedIssuer
}

func verifyTimeValidity(cert *ParsedCertificate, time der.GeneralizedTime, errors *CertErrors) {
	if time.Less(cert.TBS.ValidityNotBefore) {
		errors.AddError(kValidityFailedNotBefore)
	}
	if cert.TBS.ValidityNotAfter.Less(time) {
		errors.AddError(kValidityFailedNotAfter)
	}
}

func verifySignatureAlgorithmsMatch(cert *ParsedCertificate, errors *CertErrors) bool {
	a, b := cert.SignatureAlgorithmTLV, cert.TBS.SignatureAlgorithmTLV
	if a.Equal(b) {
		return true
	}
	alg1, ok := ParseSignatureAlgorithm(a)
	if !ok {
		errors.AddError(kUnacceptableSignatureAlgorithm)
		return false
	}
	alg2, ok := ParseSignatureAlgorithm(b)
	if !ok {
		errors.AddError(kUnacceptableSignatureAlgorithm)
		return false
	}
	if alg1 == alg2 {
		errors.AddWarning(kSignatureAlgorithmsDifferentEncoding, CreateCertErrorParams2Der("Certificate.algorithm", a, "TBSCertificate.signature", b))
		return true
	}
	errors.AddError(kSignatureAlgorithmMismatch, CreateCertErrorParams2Der("Certificate.algorithm", a, "TBSCertificate.signature", b))
	return false
}

func verifyExtendedKeyUsage(cert *ParsedCertificate, requiredKeyPurpose KeyPurpose, errors *CertErrors, isTargetCert, isTargetCertIssuer bool) {
	if requiredKeyPurpose == AnyEKU {
		return
	}
	var hasAnyEKU, hasServerAuthEKU, hasClientAuthEKU bool
	var hasCodeSigningEKU, hasTimeStampingEKU, hasOCSPSigningEKU bool
	var hasRcsMlsClientEKU, hasDocumentSigningEKU, hasEmailProtectionEKU bool
	ekuOIDCount := 0
	if cert.HasExtendedKeyUsage {
		for _, keyPurposeOID := range cert.ExtendedKeyUsage {
			ekuOIDCount++
			if keyPurposeOID.Equal(der.Input(kAnyEKU)) {
				hasAnyEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kServerAuth)) {
				hasServerAuthEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kClientAuth)) {
				hasClientAuthEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kCodeSigning)) {
				hasCodeSigningEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kTimeStamping)) {
				hasTimeStampingEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kOCSPSigning)) {
				hasOCSPSigningEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kRcsMlsClient)) {
				hasRcsMlsClientEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kEmailProtection)) {
				hasEmailProtectionEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kDocumentSigning)) {
				hasDocumentSigningEKU = true
			}
		}
	}

	const digitalSignature = 0
	if requiredKeyPurpose == RcsMlsClientAuth {
		if isTargetCert && (!cert.HasKeyUsage || !cert.KeyUsage.AssertsBit(digitalSignature) ||
			len(cert.KeyUsage.Bytes()) != 1 || cert.KeyUsage.UnusedBits() != 7) {
			errors.AddError(kKeyUsageIncorrectForRcsMlsClient)
		}
		if !cert.HasExtendedKeyUsage {
			errors.AddError(kEkuNotPresent)
		} else if ekuOIDCount != 1 || !hasRcsMlsClientEKU {
			errors.AddError(kEkuIncorrectForRcsMlsClient)
		}
		return
	}
	if requiredKeyPurpose == C2PATimestamping {
		if isTargetCert {
			if !cert.HasExtendedKeyUsage {
				errors.AddError(kEkuNotPresent)
			}
			if hasAnyEKU || hasOCSPSigningEKU || hasDocumentSigningEKU ||
				hasEmailProtectionEKU || !hasTimeStampingEKU {
				errors.AddError(kEkuIncorrectForC2PATimeStamping)
			}
		}
		return
	}
	if requiredKeyPurpose == C2PAManifest {
		if isTargetCert {
			if !cert.HasExtendedKeyUsage {
				errors.AddError(kEkuNotPresent)
			}
			if !cert.HasKeyUsage || !cert.KeyUsage.AssertsBit(digitalSignature) ||
				hasAnyEKU || hasOCSPSigningEKU || hasTimeStampingEKU ||
				(!hasEmailProtectionEKU && !hasDocumentSigningEKU) {
				errors.AddError(kEkuIncorrectForC2PAManifest)
			}
		}
		return
	}
	if requiredKeyPurpose == ClientAuthStrictLeaf {
		if !isTargetCert {
			requiredKeyPurpose = ClientAuth
		} else {
			requiredKeyPurpose = ClientAuthStrict
		}
	}
	if requiredKeyPurpose == ServerAuthStrictLeaf {
		if !isTargetCert {
			requiredKeyPurpose = ServerAuth
		} else {
			requiredKeyPurpose = ServerAuthStrict
		}
	}
	addErrorIfStrict := func(id CertErrorID) {
		if requiredKeyPurpose == ServerAuthStrict || requiredKeyPurpose == ClientAuthStrict {
			errors.AddError(id)
		} else {
			errors.AddWarning(id)
		}
	}
	if isTargetCert {
		if !cert.HasExtendedKeyUsage {
			errors.AddWarning(kEkuNotPresent)
		} else {
			if hasCodeSigningEKU {
				addErrorIfStrict(kEkuHasProhibitedCodeSigning)
			}
			if hasOCSPSigningEKU {
				addErrorIfStrict(kEkuHasProhibitedOCSPSigning)
			}
			if hasTimeStampingEKU {
				addErrorIfStrict(kEkuHasProhibitedTimeStamping)
			}
		}
	} else if isTargetCertIssuer {
		if cert.HasExtendedKeyUsage {
			if hasCodeSigningEKU {
				addErrorIfStrict(kEkuHasProhibitedCodeSigning)
			}
			if hasTimeStampingEKU {
				addErrorIfStrict(kEkuHasProhibitedTimeStamping)
			}
		}
	}

	switch requiredKeyPurpose {
	case AnyEKU, ClientAuthStrictLeaf, ServerAuthStrictLeaf, RcsMlsClientAuth, C2PATimestamping, C2PAManifest:
		return
	case ServerAuth, ServerAuthStrict:
		if hasAnyEKU && !hasServerAuthEKU {
			if isTargetCert || isTargetCertIssuer {
				errors.AddWarning(kEkuLacksServerAuthButHasAnyEKU)
			} else {
				hasServerAuthEKU = true
			}
		}
		if isTargetCertIssuer && !cert.HasExtendedKeyUsage {
			hasServerAuthEKU = true
		}
		if requiredKeyPurpose == ServerAuth {
			if cert.HasExtendedKeyUsage && !hasServerAuthEKU && !hasAnyEKU {
				errors.AddError(kEkuLacksServerAuth)
			}
		} else if !hasServerAuthEKU {
			errors.AddError(kEkuLacksServerAuth)
		}
	case ClientAuth, ClientAuthStrict:
		if hasAnyEKU && !hasClientAuthEKU {
			if isTargetCert || isTargetCertIssuer {
				errors.AddWarning(kEkuLacksClientAuthButHasAnyEKU)
			} else {
				hasClientAuthEKU = true
			}
		}
		if requiredKeyPurpose == ClientAuth {
			if cert.HasExtendedKeyUsage && !hasClientAuthEKU && !hasAnyEKU {
				errors.AddError(kEkuLacksClientAuth)
			}
		} else if !hasClientAuthEKU {
			errors.AddError(kEkuLacksClientAuth)
		}
	}
}

// PolicySet stores the DER value of each OID, excluding its tag and length.
type PolicySet map[string]struct{}

type policyNode struct {
	parentPolicies    []string
	mapped, reachable bool
}

type policyLevel map[string]*policyNode

type levelDetails struct {
	expectedPolicyMap map[string][]string
	hasAnyPolicy      bool
}

// validPolicyGraph follows the inverted expected-policy map in
// verify_certificate_chain.cc. A policy with no parents descends from anyPolicy.
type validPolicyGraph struct {
	levels       []policyLevel
	currentLevel levelDetails
}

func (g *validPolicyGraph) init() {
	g.setNull()
	g.startLevel()
	g.addAnyPolicyNode()
}

func (g *validPolicyGraph) isNull() bool {
	return !g.currentLevel.hasAnyPolicy && (len(g.levels) == 0 || len(g.levels[len(g.levels)-1]) == 0)
}

func (g *validPolicyGraph) setNull() {
	g.levels = nil
	g.currentLevel = levelDetails{}
}

func (g *validPolicyGraph) startLevel() levelDetails {
	if len(g.levels) > 0 {
		for policy, node := range g.levels[len(g.levels)-1] {
			if !node.mapped {
				expected := g.currentLevel.expectedPolicyMap
				expected[policy] = append(expected[policy], policy)
			}
		}
	}
	prev := g.currentLevel
	g.levels = append(g.levels, make(policyLevel))
	g.currentLevel = levelDetails{expectedPolicyMap: make(map[string][]string)}
	return prev
}

func (g *validPolicyGraph) getUserConstrainedPolicySet(initial PolicySet) PolicySet {
	result := make(PolicySet)
	if len(g.levels) == 0 {
		return result
	}
	_, any := initial[kAnyPolicyOid]
	if g.currentLevel.hasAnyPolicy {
		if any {
			return PolicySet{kAnyPolicyOid: {}}
		}
		for oid := range initial {
			result[oid] = struct{}{}
		}
		return result
	}
	for _, node := range g.levels[len(g.levels)-1] {
		node.reachable = true
	}
	for i := len(g.levels) - 1; i >= 0; i-- {
		for policy, node := range g.levels[i] {
			if !node.reachable {
				continue
			}
			if len(node.parentPolicies) == 0 {
				if _, ok := initial[policy]; any || ok {
					result[policy] = struct{}{}
				}
			} else if i > 0 {
				for _, parent := range node.parentPolicies {
					if n := g.levels[i-1][parent]; n != nil {
						n.reachable = true
					}
				}
			}
		}
	}
	return result
}

func (g *validPolicyGraph) addAnyPolicyNode() { g.currentLevel.hasAnyPolicy = true }

func (g *validPolicyGraph) addNode(policy string, parents []string) {
	g.addNodeReturningIterator(policy, parents)
}

func (g *validPolicyGraph) addNodeWithParentAnyPolicy(policy string) { g.addNode(policy, nil) }

func (g *validPolicyGraph) addPolicyMapping(issuer, subject string) {
	if len(g.levels) == 0 {
		return
	}
	node := g.levels[len(g.levels)-1][issuer]
	if node == nil {
		if !g.currentLevel.hasAnyPolicy {
			return
		}
		node = g.addNodeReturningIterator(issuer, nil)
	}
	node.mapped = true
	expected := g.currentLevel.expectedPolicyMap
	expected[subject] = append(expected[subject], issuer)
}

func (g *validPolicyGraph) deleteNode(policy string) {
	if len(g.levels) > 0 {
		delete(g.levels[len(g.levels)-1], policy)
	}
}

func (g *validPolicyGraph) addNodeReturningIterator(policy string, parents []string) *policyNode {
	level := g.levels[len(g.levels)-1]
	if node := level[policy]; node != nil {
		return node
	}
	node := &policyNode{parentPolicies: parents}
	level[policy] = node
	return node
}

type MTCCosigner struct {
	SignatureAlgorithm SignatureAlgorithm
	Key                der.Input
}

type VerifyCertificateChainDelegate interface {
	IsSignatureAlgorithmAcceptable(SignatureAlgorithm, *CertErrors) bool
	IsPublicKeyAcceptable(*evp.PKey, *CertErrors) bool
	GetVerifyCache() SignatureVerifyCache
	AcceptPreCertificates() bool
	GetMTCCosigner([]byte) *MTCCosigner
	IsCosignatureVerificationResultAcceptable(*MTCAnchor, [][]byte) bool
	IsDebugLogEnabled() bool
	DebugLog(string)
}

type pathVerifier struct {
	validPolicyGraph                                validPolicyGraph
	userConstrainedPolicySet                        PolicySet
	nameConstraintsList                             []*NameConstraints
	explicitPolicy, inhibitAnyPolicy, policyMapping int
	workingPublicKey                                *evp.PKey
	workingNormalizedIssuerName                     string
	workingMTCAnchor                                *MTCAnchor
	maxPathLength                                   int
	delegate                                        VerifyCertificateChainDelegate
}

func (v *pathVerifier) verifyPolicies(cert *ParsedCertificate, target bool, errors *CertErrors) {
	g := &v.validPolicyGraph
	if cert.HasPolicyOIDs && !g.isNull() {
		prev := g.startLevel()
		certHasAnyPolicy := false
		for _, id := range cert.PolicyOIDs {
			oid := string(id)
			if oid == kAnyPolicyOid {
				certHasAnyPolicy = true
				continue
			}
			if parents, ok := prev.expectedPolicyMap[oid]; ok {
				g.addNode(oid, parents)
				delete(prev.expectedPolicyMap, oid)
			} else if prev.hasAnyPolicy {
				g.addNodeWithParentAnyPolicy(oid)
			}
		}
		if certHasAnyPolicy && (v.inhibitAnyPolicy > 0 || !target && isSelfIssued(cert)) {
			for id, parents := range prev.expectedPolicyMap {
				g.addNode(id, parents)
			}
			if prev.hasAnyPolicy {
				g.addAnyPolicyNode()
			}
		}
	}
	if !cert.HasPolicyOIDs {
		g.setNull()
	}
	if v.explicitPolicy == 0 && g.isNull() {
		errors.AddError(kNoValidPolicy)
	}
}

func (v *pathVerifier) verifyPolicyMappings(cert *ParsedCertificate, errors *CertErrors) {
	if !cert.HasPolicyMappings {
		return
	}
	g := &v.validPolicyGraph
	for _, m := range cert.PolicyMappings {
		if string(m.IssuerDomainPolicy) == kAnyPolicyOid || string(m.SubjectDomainPolicy) == kAnyPolicyOid {
			g.setNull()
			errors.AddError(kPolicyMappingAnyPolicy)
			return
		}
	}
	if v.policyMapping > 0 {
		for _, m := range cert.PolicyMappings {
			g.addPolicyMapping(string(m.IssuerDomainPolicy), string(m.SubjectDomainPolicy))
		}
	}
	if v.policyMapping == 0 {
		for _, m := range cert.PolicyMappings {
			g.deleteNode(string(m.IssuerDomainPolicy))
		}
	}
}

func (v *pathVerifier) applyPolicyConstraints(cert *ParsedCertificate) {
	if cert.HasPolicyConstraints {
		if n := cert.PolicyConstraints.RequireExplicitPolicy; n != nil && int(*n) < v.explicitPolicy {
			v.explicitPolicy = int(*n)
		}
		if n := cert.PolicyConstraints.InhibitPolicyMapping; n != nil && int(*n) < v.policyMapping {
			v.policyMapping = int(*n)
		}
	}
	if n := cert.InhibitAnyPolicy; n != nil && int(*n) < v.inhibitAnyPolicy {
		v.inhibitAnyPolicy = int(*n)
	}
}

func verifyMTCProofSignaturePlants04(cosignerID bs.CBS, logIDText string, start, end uint64,
	expectedSubtreeHash TreeHash, signature []byte, signatureAlgorithm SignatureAlgorithm,
	keyBytes der.Input, cache SignatureVerifyCache) bool {
	var cosignedMessage bs.CBB
	defer cosignedMessage.Cleanup()
	if !cosignedMessage.Init(12 + 48 + 8 + 48 + 8 + 8 + 32) {
		return false
	}
	// kLabel includes the terminating NUL in its twelve bytes.
	const label = "subtree/v1\n\x00"
	if !cosignedMessage.AddBytes([]byte(label)) {
		return false
	}
	const taiPrefix = "oid/1.3.6.1.4.1."
	cosignerIDText, ok := cosignerID.ASN1RelativeOIDToText()
	if !ok {
		return false
	}
	var cosignerName bs.CBB
	if !cosignedMessage.AddU8LengthPrefixed(&cosignerName) ||
		!cosignerName.AddBytes([]byte(taiPrefix)) ||
		!cosignerName.AddBytes([]byte(cosignerIDText)) {
		return false
	}
	if !cosignedMessage.AddU64(0) {
		return false
	}
	var logOrigin bs.CBB
	if !cosignedMessage.AddU8LengthPrefixed(&logOrigin) ||
		!logOrigin.AddBytes([]byte(taiPrefix)) ||
		!logOrigin.AddBytes([]byte(logIDText)) {
		return false
	}
	if !cosignedMessage.AddU64(start) || !cosignedMessage.AddU64(end) {
		return false
	}
	if !cosignedMessage.AddBytes(expectedSubtreeHash[:]) {
		return false
	}
	if !cosignedMessage.Flush() {
		return false
	}
	return VerifySignedDataWithSPKI(signatureAlgorithm, cosignedMessage.Data(),
		der.NewBitString(signature, 0), keyBytes, cache)
}

func verifyMTC(cert *ParsedCertificate, mtcAnchor *MTCAnchor, delegate VerifyCertificateChainDelegate) bool {
	if cert.SignatureAlgorithm == nil || *cert.SignatureAlgorithm != MtcProofDraftPlants04 {
		return false
	}
	var start, end uint64
	var extensions, inclusionProof, signatures bs.CBS
	var mtcProof bs.CBS
	mtcProof.Init(cert.SignatureValue.Bytes())
	if cert.SignatureValue.UnusedBits() != 0 ||
		!mtcProof.GetU16LengthPrefixed(&extensions) ||
		!mtcProof.GetU48(&start) || !mtcProof.GetU48(&end) ||
		!mtcProof.GetU16LengthPrefixed(&inclusionProof) ||
		!mtcProof.GetU16LengthPrefixed(&signatures) ||
		mtcProof.Len() != 0 {
		return false
	}

	var serial uint64
	if !der.ParseUint64(cert.TBS.SerialNumber, &serial) {
		return false
	}
	index := serial & ((1 << 48) - 1)
	logNumber := uint16(serial >> 48)
	if logNumber == 0 {
		return false
	}

	var entryHashCtx digest.Context
	if !entryHashCtx.Init(digest.SHA256()) {
		return false
	}
	domainSeparator := [...]byte{0}
	if !entryHashCtx.Update(domainSeparator[:]) {
		return false
	}
	extensionsLength := [2]byte{byte(extensions.Len() >> 8), byte(extensions.Len() & 0xff)}
	if !entryHashCtx.Update(extensionsLength[:]) ||
		!entryHashCtx.Update(extensions.Data()) {
		return false
	}
	tbsCertEntry := [...]byte{0, 1}
	if !entryHashCtx.Update(tbsCertEntry[:]) {
		return false
	}
	if cert.TBS.Version != V1 {
		var versionOuter, version bs.CBB
		defer versionOuter.Cleanup()
		if !versionOuter.Init(0) ||
			!versionOuter.AddASN1(&version, bs.ContextSpecific|bs.Constructed|0) ||
			!version.AddASN1Uint64(uint64(cert.TBS.Version)) ||
			!versionOuter.Flush() ||
			!entryHashCtx.Update(versionOuter.Data()) {
			return false
		}
	}
	if !entryHashCtx.Update(cert.TBS.IssuerTLV) ||
		!entryHashCtx.Update(cert.TBS.ValidityTLV) ||
		!entryHashCtx.Update(cert.TBS.SubjectTLV) {
		return false
	}

	var spki, spkiSequence, spkiAlgorithmTLV bs.CBS
	spki.Init(cert.TBS.SPKITLV)
	if !spki.GetASN1(&spkiSequence, bs.Sequence) ||
		!spkiSequence.GetASN1Element(&spkiAlgorithmTLV, bs.Sequence) ||
		!entryHashCtx.Update(spkiAlgorithmTLV.Data()) {
		return false
	}
	spkiHashTagAndLength := [...]byte{byte(bs.OctetString), sha256.Size}
	if !entryHashCtx.Update(spkiHashTagAndLength[:]) {
		return false
	}
	spkiHash := sha256.Sum256(cert.TBS.SPKITLV)
	if !entryHashCtx.Update(spkiHash[:]) {
		return false
	}
	if !entryHashCtx.Update(cert.TBS.BytesAfterSPKI) {
		return false
	}
	var entryHash TreeHash
	if !entryHashCtx.Final(entryHash[:], nil) {
		return false
	}

	subtreeRange := Subtree{start, end}
	expectedSubtreeHash := EvaluateMerkleSubtreeInclusionProof(inclusionProof.Data(), index, entryHash, subtreeRange)
	if expectedSubtreeHash == nil {
		return false
	}
	if mtcAnchor == nil {
		return false
	}
	trustedSubtreeHash := mtcAnchor.SubtreeHash(logNumber, subtreeRange)
	var caID bs.CBS
	caID.Init(mtcAnchor.caID)
	caIDText, ok := caID.ASN1RelativeOIDToText()
	if !ok {
		return false
	}
	if delegate.IsDebugLogEnabled() {
		trustedSubtreeHashString := "not found"
		if trustedSubtreeHash != nil {
			trustedSubtreeHashString = HexEncode(trustedSubtreeHash[:])
		}
		delegate.DebugLog(fmt.Sprintf("VerifyMTC:\n ca_id=%s\n log_number=%d\n index=%d\n start=%d\n end=%d\n"+
			" expected_subtree_hash=%s\n trusted_subtree_hash=%s\n known_trusted_subtrees=%s\n",
			caIDText, logNumber, index, start, end, HexEncode(expectedSubtreeHash[:]),
			trustedSubtreeHashString, mtcAnchor.TrustedSubtreesDebugString()))
	}
	if trustedSubtreeHash != nil {
		return subtle.ConstantTimeCompare(expectedSubtreeHash[:], trustedSubtreeHash[:]) == 1
	}

	logIDText := caIDText + ".0." + strconv.Itoa(int(logNumber))
	var validAdditionalCosigners [][]byte
	foundValidCASignature := false
	var prevCosignerID []byte
	for signatures.Len() > 0 {
		var cbsCosignerID, signature bs.CBS
		if !signatures.GetU8LengthPrefixed(&cbsCosignerID) ||
			cbsCosignerID.Len() == 0 ||
			!signatures.GetU16LengthPrefixed(&signature) {
			return false
		}
		cosignerID := cbsCosignerID.Data()
		if len(prevCosignerID) > 0 {
			if len(prevCosignerID) > len(cosignerID) {
				return false
			}
			if len(prevCosignerID) == len(cosignerID) &&
				bytes.Compare(prevCosignerID, cosignerID) >= 0 {
				return false
			}
		}
		if bytes.Equal(cosignerID, mtcAnchor.caID) {
			foundValidCASignature = verifyMTCProofSignaturePlants04(cbsCosignerID, logIDText,
				start, end, *expectedSubtreeHash, signature.Data(),
				mtcAnchor.caSignatureAlgorithm, mtcAnchor.caKey, delegate.GetVerifyCache())
			if delegate.IsDebugLogEnabled() {
				status := "invalid"
				if foundValidCASignature {
					status = "valid"
				}
				delegate.DebugLog("VerifyMTC: CA signature " + status)
			}
		} else {
			cosigner := delegate.GetMTCCosigner(cosignerID)
			thisCosignatureWasValid := false
			if cosigner != nil && verifyMTCProofSignaturePlants04(cbsCosignerID, logIDText,
				start, end, *expectedSubtreeHash, signature.Data(),
				cosigner.SignatureAlgorithm, cosigner.Key, delegate.GetVerifyCache()) {
				validAdditionalCosigners = append(validAdditionalCosigners, bytes.Clone(cosignerID))
				thisCosignatureWasValid = true
			}
			if delegate.IsDebugLogEnabled() {
				cosignerIDText, ok := cbsCosignerID.ASN1RelativeOIDToText()
				if !ok {
					cosignerIDText = "<invalid ID>"
				}
				cosignatureResult := "unknown cosigner"
				if cosigner != nil {
					cosignatureResult = "invalid"
					if thisCosignatureWasValid {
						cosignatureResult = "valid"
					}
				}
				delegate.DebugLog("VerifyMTC: cosignature " + cosignerIDText + " " + cosignatureResult)
			}
		}
		prevCosignerID = cosignerID
	}
	if foundValidCASignature {
		return delegate.IsCosignatureVerificationResultAcceptable(mtcAnchor, validAdditionalCosigners)
	}
	return false
}

const keyUsageBitKeyCertSign = 5

// The short-circuit flag is independent of the accumulated time, name,
// policy and EKU errors. An unusable signature stops the chain walk.
func (v *pathVerifier) basicCertificateProcessing(cert *ParsedCertificate, isTargetCert, isTargetCertIssuer bool,
	time der.GeneralizedTime, requiredKeyPurpose KeyPurpose, errors *CertErrors, shortcircuitChainValidation *bool) {
	*shortcircuitChainValidation = false
	if !verifySignatureAlgorithmsMatch(cert, errors) {
		if !errors.ContainsAnyErrorWithSeverity(SeverityHigh) {
			panic("signature algorithm mismatch without a certificate error")
		}
		*shortcircuitChainValidation = true
	}
	if cert.SignatureAlgorithm == nil ||
		!v.delegate.IsSignatureAlgorithmAcceptable(*cert.SignatureAlgorithm, errors) {
		*shortcircuitChainValidation = true
		errors.AddError(kUnacceptableSignatureAlgorithm)
		return
	}

	if v.workingPublicKey != nil {
		if !VerifySignedData(*cert.SignatureAlgorithm, cert.TbsCertificateTLV,
			cert.SignatureValue, v.workingPublicKey, v.delegate.GetVerifyCache()) {
			*shortcircuitChainValidation = true
			errors.AddError(kVerifySignedDataFailed)
		}
	} else if v.workingMTCAnchor != nil {
		if !isTargetCert {
			*shortcircuitChainValidation = true
			errors.AddError(kMaxPathLengthViolated)
		} else if !verifyMTC(cert, v.workingMTCAnchor, v.delegate) {
			*shortcircuitChainValidation = true
			errors.AddError(kVerifySignedDataFailed)
		}
	} else {
		*shortcircuitChainValidation = true
	}
	if *shortcircuitChainValidation {
		return
	}

	verifyTimeValidity(cert, time, errors)
	if cert.NormalizedIssuer != v.workingNormalizedIssuerName {
		errors.AddError(kSubjectDoesNotMatchIssuer)
	}
	if len(v.nameConstraintsList) != 0 && (!isSelfIssued(cert) || isTargetCert) {
		for _, nc := range v.nameConstraintsList {
			nc.IsPermittedCert(der.Input(cert.NormalizedSubject), cert.SubjectAltNames, errors)
		}
	}
	v.verifyPolicies(cert, isTargetCert, errors)
	verifyExtendedKeyUsage(cert, requiredKeyPurpose, errors, isTargetCert, isTargetCertIssuer)
}

func (v *pathVerifier) prepareForNextCertificate(cert *ParsedCertificate, purpose KeyPurpose, errors *CertErrors) {
	v.verifyPolicyMappings(cert, errors)
	v.workingNormalizedIssuerName = cert.NormalizedSubject
	v.workingPublicKey = v.parseAndCheckPublicKey(cert.TBS.SPKITLV, errors)
	v.workingMTCAnchor = nil
	if cert.NameConstraints != nil {
		v.nameConstraintsList = append(v.nameConstraintsList, cert.NameConstraints)
	}
	if !isSelfIssued(cert) {
		if v.explicitPolicy > 0 {
			v.explicitPolicy--
		}
		if v.policyMapping > 0 {
			v.policyMapping--
		}
		if v.inhibitAnyPolicy > 0 {
			v.inhibitAnyPolicy--
		}
	}
	v.applyPolicyConstraints(cert)
	if !cert.HasBasicConstraints {
		errors.AddError(kMissingBasicConstraints)
	} else if !cert.BasicConstraints.IsCA {
		errors.AddError(kBasicConstraintsIndicatesNotCa)
	}
	if !isSelfIssued(cert) {
		if v.maxPathLength == 0 {
			errors.AddError(kMaxPathLengthViolated)
		} else {
			v.maxPathLength--
		}
	}
	if cert.HasBasicConstraints && cert.BasicConstraints.HasPathLen && int(cert.BasicConstraints.PathLen) < v.maxPathLength {
		v.maxPathLength = int(cert.BasicConstraints.PathLen)
	}
	if cert.HasKeyUsage && !cert.KeyUsage.AssertsBit(keyUsageBitKeyCertSign) {
		errors.AddError(kKeyCertSignBitNotSet)
	}
	verifyNoUnconsumedCriticalExtensions(cert, errors, v.delegate.AcceptPreCertificates(), purpose)
}

func verifyTargetCertIsNotCA(cert *ParsedCertificate, purpose KeyPurpose, errors *CertErrors) {
	if cert.HasBasicConstraints && cert.BasicConstraints.IsCA {
		switch purpose {
		case AnyEKU:
		case ServerAuth, ClientAuth:
			errors.AddWarning(kTargetCertShouldNotBeCa)
		case ServerAuthStrict, ClientAuthStrict, ClientAuthStrictLeaf, ServerAuthStrictLeaf, RcsMlsClientAuth, C2PATimestamping, C2PAManifest:
			errors.AddError(kTargetCertShouldNotBeCa)
		}
	}
}

func (v *pathVerifier) wrapUp(cert *ParsedCertificate, purpose KeyPurpose, initial PolicySet, allowPrecertificate bool, errors *CertErrors) {
	if v.explicitPolicy > 0 {
		v.explicitPolicy--
	}
	if n := cert.PolicyConstraints.RequireExplicitPolicy; cert.HasPolicyConstraints && n != nil && *n == 0 {
		v.explicitPolicy = 0
	}
	verifyNoUnconsumedCriticalExtensions(cert, errors, allowPrecertificate, purpose)
	v.userConstrainedPolicySet = v.validPolicyGraph.getUserConstrainedPolicySet(initial)
	if v.explicitPolicy == 0 && len(v.userConstrainedPolicySet) == 0 {
		errors.AddError(kNoValidPolicy)
	}
	verifyTargetCertIsNotCA(cert, purpose, errors)
	v.parseAndCheckPublicKey(cert.TBS.SPKITLV, errors)
}

func (v *pathVerifier) applyTrustAnchorConstraints(cert *ParsedCertificate, purpose KeyPurpose, errors *CertErrors) {
	if cert.HasPolicyOIDs {
		v.verifyPolicies(cert, false, errors)
	}
	v.verifyPolicyMappings(cert, errors)
	v.applyPolicyConstraints(cert)
	if cert.HasKeyUsage && !cert.KeyUsage.AssertsBit(keyUsageBitKeyCertSign) {
		errors.AddError(kKeyCertSignBitNotSet)
	}
	verifyExtendedKeyUsage(cert, purpose, errors, false, false)
	if cert.NameConstraints != nil {
		v.nameConstraintsList = append(v.nameConstraintsList, cert.NameConstraints)
	}
	if cert.HasBasicConstraints {
		if !cert.BasicConstraints.IsCA {
			errors.AddError(kBasicConstraintsIndicatesNotCa)
		}
		if cert.BasicConstraints.HasPathLen {
			v.maxPathLength = int(cert.BasicConstraints.PathLen)
		}
	}
	verifyNoUnconsumedCriticalExtensions(cert, errors, false, purpose)
}

func (v *pathVerifier) processRootCertificate(cert *ParsedCertificate, trustAnchor TrustAnchor,
	time der.GeneralizedTime, requiredKeyPurpose KeyPurpose, errors *CertErrors, shortcircuitChainValidation *bool) {
	*shortcircuitChainValidation = false
	trust := trustAnchor.Trust
	switch trust.Type {
	case Unspecified, TrustedLeaf:
		errors.AddError(kCertIsNotTrustAnchor)
		*shortcircuitChainValidation = true
	case Distrusted:
		errors.AddError(kDistrustedByTrustStore)
		*shortcircuitChainValidation = true
	case TrustedAnchor, TrustedAnchorOrLeaf:
	default:
		errors.AddError(kInternalError)
		*shortcircuitChainValidation = true
	}
	if *shortcircuitChainValidation {
		return
	}

	if trust.EnforceAnchorExpiry {
		verifyTimeValidity(cert, time, errors)
	}
	if trust.EnforceAnchorConstraints {
		if trust.RequireAnchorBasicConstraints && !cert.HasBasicConstraints {
			switch cert.TBS.Version {
			case V1, V2:
			case V3:
				errors.AddError(kMissingBasicConstraints)
			}
		}
		v.applyTrustAnchorConstraints(cert, requiredKeyPurpose, errors)
	}

	mtcAnchor := trustAnchor.MTC
	if mtcAnchor != nil {
		v.workingMTCAnchor = mtcAnchor
	} else {
		v.workingPublicKey = v.parseAndCheckPublicKey(cert.TBS.SPKITLV, errors)
	}
	v.workingNormalizedIssuerName = cert.NormalizedSubject
}

func (v *pathVerifier) processSingleCertChain(cert *ParsedCertificate, trust CertificateTrust, time der.GeneralizedTime, purpose KeyPurpose, errors *CertErrors) {
	switch trust.Type {
	case Unspecified, TrustedAnchor:
		errors.AddError(kCertIsNotTrustAnchor)
		return
	case Distrusted:
		errors.AddError(kDistrustedByTrustStore)
		return
	case TrustedLeaf, TrustedAnchorOrLeaf:
	default:
		errors.AddError(kInternalError)
		return
	}
	v.parseAndCheckPublicKey(cert.TBS.SPKITLV, errors)
	if trust.RequireLeafSelfSigned {
		if !VerifyCertificateIsSelfSigned(cert, v.delegate.GetVerifyCache(), errors) {
			if !errors.ContainsAnyErrorWithSeverity(SeverityHigh) {
				errors.AddError(kInternalError)
			}
			return
		}
	}
	verifyTimeValidity(cert, time, errors)
	verifyExtendedKeyUsage(cert, purpose, errors, true, false)
	verifyNoUnconsumedCriticalExtensions(cert, errors, false, purpose)
}

func (v *pathVerifier) parseAndCheckPublicKey(spki der.Input, errors *CertErrors) *evp.PKey {
	var key *evp.PKey
	if !ParsePublicKey(spki, &key) {
		errors.AddError(kFailedParsingSpki)
		return nil
	}
	if !v.delegate.IsPublicKeyAcceptable(key, errors) {
		errors.AddError(kUnacceptablePublicKey)
	}
	return key
}

func (v *pathVerifier) run(certs ParsedCertificateList, lastCertTrust TrustAnchor,
	delegate VerifyCertificateChainDelegate, time der.GeneralizedTime,
	requiredKeyPurpose KeyPurpose, initialExplicitPolicy bool, userInitialPolicySet PolicySet,
	initialPolicyMappingInhibit, initialAnyPolicyInhibit bool,
	userConstrainedPolicySet *PolicySet, errors *CertPathErrors) {
	if delegate == nil || errors == nil {
		panic("missing certificate chain delegate or errors")
	}
	v.delegate = delegate
	if len(certs) == 0 {
		errors.GetOtherErrors().AddError(kChainIsEmpty)
		return
	}
	if len(certs) == 1 {
		v.processSingleCertChain(certs[0], lastCertTrust.Trust, time, requiredKeyPurpose,
			errors.GetErrorsForCert(0))
		return
	}
	n := len(certs) - 1
	v.validPolicyGraph.init()
	v.explicitPolicy = n + 1
	if initialExplicitPolicy {
		v.explicitPolicy = 0
	}
	v.inhibitAnyPolicy = n + 1
	if initialAnyPolicyInhibit {
		v.inhibitAnyPolicy = 0
	}
	v.policyMapping = n + 1
	if initialPolicyMappingInhibit {
		v.policyMapping = 0
	}
	v.maxPathLength = n

	for i := 0; i < len(certs); i++ {
		indexIntoCerts := len(certs) - i - 1
		isTargetCert := indexIntoCerts == 0
		isTargetCertIssuer := indexIntoCerts == 1
		isRootCert := i == 0
		cert := certs[indexIntoCerts]
		certErrors := errors.GetErrorsForCert(indexIntoCerts)

		if isRootCert {
			shortcircuitChainValidation := false
			v.processRootCertificate(cert, lastCertTrust, time, requiredKeyPurpose,
				certErrors, &shortcircuitChainValidation)
			if shortcircuitChainValidation {
				if !certErrors.ContainsAnyErrorWithSeverity(SeverityHigh) {
					panic("root verification stopped without a certificate error")
				}
				return
			}
			continue
		}

		shortcircuitChainValidation := false
		v.basicCertificateProcessing(cert, isTargetCert, isTargetCertIssuer, time,
			requiredKeyPurpose, certErrors, &shortcircuitChainValidation)
		if shortcircuitChainValidation {
			if !errors.ContainsAnyErrorWithSeverity(SeverityHigh) {
				panic("chain verification stopped without a certificate error")
			}
			return
		}

		if !isTargetCert {
			v.prepareForNextCertificate(cert, requiredKeyPurpose, certErrors)
		} else {
			v.wrapUp(cert, requiredKeyPurpose, userInitialPolicySet, delegate.AcceptPreCertificates(), certErrors)
		}
	}

	if userConstrainedPolicySet != nil {
		*userConstrainedPolicySet = v.userConstrainedPolicySet
	}
}

func VerifyCertificateChain(certs ParsedCertificateList, lastCertTrust TrustAnchor,
	delegate VerifyCertificateChainDelegate, time der.GeneralizedTime,
	requiredKeyPurpose KeyPurpose, initialExplicitPolicy bool, userInitialPolicySet PolicySet,
	initialPolicyMappingInhibit, initialAnyPolicyInhibit bool,
	userConstrainedPolicySet *PolicySet, errors *CertPathErrors) {
	var verifier pathVerifier
	verifier.run(certs, lastCertTrust, delegate, time, requiredKeyPurpose,
		initialExplicitPolicy, userInitialPolicySet, initialPolicyMappingInhibit,
		initialAnyPolicyInhibit, userConstrainedPolicySet, errors)
}

// VerifyCertificateIsSelfSigned checks name equality and the signature only.
// As in BoringSSL, it does not apply a chain's algorithm policy or imply trust.
func VerifyCertificateIsSelfSigned(cert *ParsedCertificate, cache SignatureVerifyCache, errors *CertErrors) bool {
	if cert.NormalizedSubject != cert.NormalizedIssuer {
		if errors != nil {
			errors.AddError(kSubjectDoesNotMatchIssuer)
		}
		return false
	}
	if cert.SignatureAlgorithm == nil {
		if errors != nil {
			errors.AddError(kUnacceptableSignatureAlgorithm)
		}
		return false
	}
	if !VerifySignedDataWithSPKI(*cert.SignatureAlgorithm, cert.TbsCertificateTLV, cert.SignatureValue, cert.TBS.SPKITLV, cache) {
		if errors != nil {
			errors.AddError(kVerifySignedDataFailed)
		}
		return false
	}
	return true
}
