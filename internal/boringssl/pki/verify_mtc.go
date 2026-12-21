// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/verify_certificate_chain.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strconv"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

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
