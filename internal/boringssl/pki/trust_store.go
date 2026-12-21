// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/trust_store.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

type CertificateTrustType int

const (
	Distrusted CertificateTrustType = iota
	Unspecified
	TrustedAnchor
	TrustedAnchorOrLeaf
	TrustedLeaf
)

type CertificateTrust struct {
	Type                                                 CertificateTrustType
	EnforceAnchorExpiry, EnforceAnchorConstraints        bool
	RequireAnchorBasicConstraints, RequireLeafSelfSigned bool
}

func ForTrustAnchor() CertificateTrust       { return CertificateTrust{Type: TrustedAnchor} }
func ForTrustAnchorOrLeaf() CertificateTrust { return CertificateTrust{Type: TrustedAnchorOrLeaf} }
func ForTrustedLeaf() CertificateTrust       { return CertificateTrust{Type: TrustedLeaf} }
func ForUnspecified() CertificateTrust       { return CertificateTrust{Type: Unspecified} }
func ForDistrusted() CertificateTrust        { return CertificateTrust{Type: Distrusted} }

func (t CertificateTrust) WithEnforceAnchorExpiry(v bool) CertificateTrust {
	t.EnforceAnchorExpiry = v
	return t
}

func (t CertificateTrust) WithEnforceAnchorConstraints(v bool) CertificateTrust {
	t.EnforceAnchorConstraints = v
	return t
}

func (t CertificateTrust) WithRequireAnchorBasicConstraints(v bool) CertificateTrust {
	t.RequireAnchorBasicConstraints = v
	return t
}

func (t CertificateTrust) WithRequireLeafSelfSigned(v bool) CertificateTrust {
	t.RequireLeafSelfSigned = v
	return t
}

func (t CertificateTrust) IsTrustAnchor() bool {
	switch t.Type {
	case Distrusted, Unspecified, TrustedLeaf:
		return false
	case TrustedAnchor, TrustedAnchorOrLeaf:
		return true
	}
	return false
}

func (t CertificateTrust) IsTrustLeaf() bool {
	switch t.Type {
	case TrustedLeaf, TrustedAnchorOrLeaf:
		return true
	case Distrusted, Unspecified, TrustedAnchor:
		return false
	}
	return false
}

func (t CertificateTrust) IsDistrusted() bool {
	switch t.Type {
	case Distrusted:
		return true
	case Unspecified, TrustedAnchor, TrustedAnchorOrLeaf, TrustedLeaf:
		return false
	}
	return false
}

func (t CertificateTrust) HasUnspecifiedTrust() bool {
	switch t.Type {
	case Unspecified:
		return true
	case Distrusted, TrustedAnchor, TrustedAnchorOrLeaf, TrustedLeaf:
		return false
	}
	return true
}

const (
	unspecifiedStr                = "UNSPECIFIED"
	distrustedStr                 = "DISTRUSTED"
	trustedAnchorStr              = "TRUSTED_ANCHOR"
	trustedAnchorOrLeafStr        = "TRUSTED_ANCHOR_OR_LEAF"
	trustedLeafStr                = "TRUSTED_LEAF"
	enforceAnchorExpiry           = "enforce_anchor_expiry"
	enforceAnchorConstraints      = "enforce_anchor_constraints"
	requireAnchorBasicConstraints = "require_anchor_basic_constraints"
	requireLeafSelfSigned         = "require_leaf_selfsigned"
)

func (t CertificateTrust) ToDebugString() string {
	var result string
	switch t.Type {
	case Unspecified:
		result = unspecifiedStr
	case Distrusted:
		result = distrustedStr
	case TrustedAnchor:
		result = trustedAnchorStr
	case TrustedAnchorOrLeaf:
		result = trustedAnchorOrLeafStr
	case TrustedLeaf:
		result = trustedLeafStr
	}
	if t.EnforceAnchorExpiry {
		result += "+" + enforceAnchorExpiry
	}
	if t.EnforceAnchorConstraints {
		result += "+" + enforceAnchorConstraints
	}
	if t.RequireAnchorBasicConstraints {
		result += "+" + requireAnchorBasicConstraints
	}
	if t.RequireLeafSelfSigned {
		result += "+" + requireLeafSelfSigned
	}
	return result
}

func CertificateTrustFromDebugString(trustString string) *CertificateTrust {
	split := SplitString(trustString, '+')
	if len(split) == 0 {
		return nil
	}
	var trust CertificateTrust
	if IsEqualNoCase(split[0], unspecifiedStr) {
		trust = ForUnspecified()
	} else if IsEqualNoCase(split[0], distrustedStr) {
		trust = ForDistrusted()
	} else if IsEqualNoCase(split[0], trustedAnchorStr) {
		trust = ForTrustAnchor()
	} else if IsEqualNoCase(split[0], trustedAnchorOrLeafStr) {
		trust = ForTrustAnchorOrLeaf()
	} else if IsEqualNoCase(split[0], trustedLeafStr) {
		trust = ForTrustedLeaf()
	} else {
		return nil
	}
	for _, option := range split[1:] {
		if IsEqualNoCase(option, enforceAnchorExpiry) {
			trust = trust.WithEnforceAnchorExpiry(true)
		} else if IsEqualNoCase(option, enforceAnchorConstraints) {
			trust = trust.WithEnforceAnchorConstraints(true)
		} else if IsEqualNoCase(option, requireAnchorBasicConstraints) {
			trust = trust.WithRequireAnchorBasicConstraints(true)
		} else if IsEqualNoCase(option, requireLeafSelfSigned) {
			trust = trust.WithRequireLeafSelfSigned(true)
		} else {
			return nil
		}
	}
	return &trust
}

type TrustedSubtree struct {
	Range Subtree
	Hash  TreeHash
}

type LogTrustedSubtrees struct {
	LogNumber       uint16
	TrustedSubtrees []TrustedSubtree
}

type MTCAnchor struct {
	caID                 []byte
	caSignatureAlgorithm SignatureAlgorithm
	caKey                der.Input
	syntheticCert        *ParsedCertificate
	trustedSubtrees      []LogTrustedSubtrees
}

func NewMTCAnchor(caID []byte, algorithm SignatureAlgorithm, caKey der.Input, logs []LogTrustedSubtrees) *MTCAnchor {
	a := &MTCAnchor{caID: bytes.Clone(caID), caSignatureAlgorithm: algorithm, caKey: bytes.Clone(caKey)}
	for _, log := range logs {
		log.TrustedSubtrees = append([]TrustedSubtree(nil), log.TrustedSubtrees...)
		a.trustedSubtrees = append(a.trustedSubtrees, log)
	}
	a.createSyntheticCert(caID)
	return a
}

func (a *MTCAnchor) IsValid() bool {
	if a.syntheticCert == nil {
		return false
	}
	var minLogNumber uint16
	for _, log := range a.trustedSubtrees {
		if log.LogNumber <= minLogNumber {
			return false
		}
		minLogNumber = log.LogNumber
		var minSubtree Subtree
		for _, subtree := range log.TrustedSubtrees {
			if !subtree.Range.IsValid() || subtree.Range.Less(minSubtree) {
				return false
			}
			minSubtree = subtree.Range
		}
	}
	return true
}

func (a *MTCAnchor) NormalizedSubject() string   { return a.syntheticCert.NormalizedSubject }
func (a *MTCAnchor) CertTrust() CertificateTrust { return ForTrustAnchor() }
func (a *MTCAnchor) AsCert() *ParsedCertificate  { return a.syntheticCert }

func (a *MTCAnchor) SubtreeHash(logNumber uint16, target Subtree) *TreeHash {
	var subtrees []TrustedSubtree
	for _, log := range a.trustedSubtrees {
		if log.LogNumber == logNumber {
			subtrees = log.TrustedSubtrees
			break
		}
	}
	i := sort.Search(len(subtrees), func(i int) bool { return !subtrees[i].Range.Less(target) })
	if i == len(subtrees) || subtrees[i].Range != target {
		return nil
	}
	return &subtrees[i].Hash
}

func (a *MTCAnchor) TrustedSubtreesDebugString() string {
	if len(a.trustedSubtrees) == 0 {
		return "none"
	}
	var result strings.Builder
	for i, log := range a.trustedSubtrees {
		if i != 0 {
			result.WriteString(", ")
		}
		fmt.Fprintf(&result, "log %d:", log.LogNumber)
		subtrees := log.TrustedSubtrees
		if len(subtrees) == 0 {
			result.WriteString("empty")
		} else {
			fmt.Fprintf(&result, "%d subtrees(%d..%d)", len(subtrees), subtrees[0].Range.Start, subtrees[len(subtrees)-1].Range.End)
		}
	}
	return result.String()
}

func (a *MTCAnchor) createSyntheticCert(id []byte) {
	var b, cert, tbs, version, validity, seq, set, log, sig bs.CBB
	if !b.Init(0) || !b.AddASN1(&cert, bs.Sequence) || !cert.AddASN1(&tbs, bs.Sequence) ||
		!tbs.AddASN1(&version, bs.ContextSpecific|bs.Constructed|0) || !version.AddASN1Uint64(2) ||
		!tbs.AddASN1Uint64(0) || !tbs.AddASN1Element(bs.Sequence, nil) || !tbs.AddASN1Element(bs.Sequence, nil) ||
		!tbs.AddASN1(&validity, bs.Sequence) || !validity.AddASN1Element(bs.GeneralizedTime, []byte("00000101000000Z")) ||
		!validity.AddASN1Element(bs.GeneralizedTime, []byte("99991231235960Z")) ||
		!tbs.AddASN1(&seq, bs.Sequence) || !seq.AddASN1(&set, bs.Set) || !set.AddASN1(&log, bs.Sequence) ||
		!log.AddASN1Element(bs.Object, []byte{0x2b, 6, 1, 4, 1, 0x82, 0xda, 0x4b, 0x2f, 1}) {
		panic("failed to build synthetic certificate subject")
	}
	var oid bs.CBS
	oid.Init(id)
	text, ok := oid.ASN1RelativeOIDToText()
	if !ok {
		return
	}
	if !log.AddASN1Element(bs.UTF8String, []byte(text)) ||
		!tbs.AddASN1Element(bs.Sequence, nil) || !cert.AddASN1Element(bs.Sequence, nil) ||
		!cert.AddASN1(&sig, bs.BitString) || !sig.AddU8(0) || !b.Flush() {
		panic("failed to finish synthetic certificate")
	}
	a.syntheticCert = CreateParsedCertificateFromBuffer(bytes.Clone(b.Data()), ParseCertificateOptions{}, nil)
}

type TrustAnchor struct {
	Trust CertificateTrust
	MTC   *MTCAnchor
}

func (a *TrustAnchor) OverrideCertTrust(t CertificateTrust) { a.Trust = t }

type TrustStore interface {
	CertIssuerSource
	GetTrust(cert *ParsedCertificate) CertificateTrust
	GetTrustedMTCIssuerOf(cert *ParsedCertificate) *MTCAnchor
}

type TrustStoreBase struct{}

func (s TrustStoreBase) GetTrustedMTCIssuerOf(cert *ParsedCertificate) *MTCAnchor      { return nil }
func (s TrustStoreBase) AsyncGetIssuersOf(cert *ParsedCertificate, out *IssuerRequest) { *out = nil }
