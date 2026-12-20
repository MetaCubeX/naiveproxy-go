// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/internal/trust_store_chrome.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"bytes"
	_ "embed"
	"sort"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
)

// Static DER and trust anchor IDs in chromeRootCertList borrow this storage.
//
//go:embed chrome_root_store.bin
var rootStore []byte

// The v39 TLS trust anchors use only these three constraint fields. The
// generator rejects unrecognized fields before constructing the table.
type staticChromeRootCertConstraints struct {
	sctNotAfter                     int64
	minVersion, maxVersionExclusive string
}

type chromeRootCertInfo struct {
	rootCertDER                                   []byte
	constraints                                   []staticChromeRootCertConstraints
	enforceAnchorExpiry, enforceAnchorConstraints bool
	trustAnchorID                                 []byte
	crsRootID                                     int32
}

type chromeRootCertConstraints struct {
	sctNotAfter                     int64
	minVersion, maxVersionExclusive base.Version
}

func newChromeRootCertConstraints(in staticChromeRootCertConstraints) (chromeRootCertConstraints, bool) {
	out := chromeRootCertConstraints{sctNotAfter: in.sctNotAfter}
	if in.minVersion != "" {
		out.minVersion = base.NewVersion(in.minVersion)
		if !out.minVersion.IsValid() {
			return chromeRootCertConstraints{}, false
		}
	}
	if in.maxVersionExclusive != "" {
		out.maxVersionExclusive = base.NewVersion(in.maxVersionExclusive)
		if !out.maxVersionExclusive.IsValid() {
			return chromeRootCertConstraints{}, false
		}
	}
	return out, true
}

type chromeRootAnchor struct {
	certificate                                   *pki.ParsedCertificate
	constraints                                   []chromeRootCertConstraints
	enforceAnchorExpiry, enforceAnchorConstraints bool
	crsRootID                                     int32
}

type chromeRootStoreData struct {
	trustAnchors []chromeRootAnchor
	version      int64
}

func (s *chromeRootStoreData) createFromCompiledRootStore() bool {
	return s.init(chromeRootCertList[:], true, chromeRootStoreVersion)
}

func (s *chromeRootStoreData) init(certs []chromeRootCertInfo, certsAreStatic bool, version int64) bool {
	var anchors []chromeRootAnchor
	for _, info := range certs {
		cert := info.rootCertDER
		if !certsAreStatic {
			cert = bytes.Clone(cert)
		}
		var errors pki.CertErrors
		parsed := parseCertificateFromBuffer(cert, &errors)
		if parsed == nil {
			return false
		}
		var constraints []chromeRootCertConstraints
		for _, raw := range info.constraints {
			constraint, ok := newChromeRootCertConstraints(raw)
			if !ok {
				return false
			}
			constraints = append(constraints, constraint)
		}
		anchors = append(anchors, chromeRootAnchor{
			certificate:              parsed,
			constraints:              constraints,
			enforceAnchorExpiry:      info.enforceAnchorExpiry,
			enforceAnchorConstraints: info.enforceAnchorConstraints,
			crsRootID:                info.crsRootID,
		})
	}
	if len(anchors) == 0 {
		return false
	}
	s.trustAnchors = anchors
	s.version = version
	return true
}

type anchorExtraData struct {
	crsRootID   int32
	constraints []chromeRootCertConstraints
}

// Each key borrows the complete DER of a certificate held by anchors.
// The entries have the same order as flat_map<string_view, AnchorExtraData>.
type anchorExtraDataEntry struct {
	der  []byte
	data anchorExtraData
}

type trustStoreChrome struct {
	pki.TrustStoreBase
	anchors         pki.TrustStoreInMemory
	anchorExtraData []anchorExtraDataEntry
	version         int64
}

func (s *trustStoreChrome) init(data *chromeRootStoreData) {
	s.anchorExtraData = make([]anchorExtraDataEntry, 0, len(data.trustAnchors))
	for _, anchor := range data.trustAnchors {
		if anchor.crsRootID != 0 || len(anchor.constraints) != 0 {
			extra := anchorExtraData{crsRootID: anchor.crsRootID, constraints: anchor.constraints}
			*s.lookupOrInsertAnchorData(anchor.certificate.Cert) = extra
		}
		trust := pki.ForTrustAnchor()
		if anchor.enforceAnchorExpiry {
			trust = trust.WithEnforceAnchorExpiry(true)
		}
		if anchor.enforceAnchorConstraints {
			trust = trust.WithEnforceAnchorConstraints(true)
		}
		s.anchors.AddCertificate(anchor.certificate, trust)
	}
	s.version = data.version
}

func (s *trustStoreChrome) SyncGetIssuersOf(cert *pki.ParsedCertificate, issuers *pki.ParsedCertificateList) {
	s.anchors.SyncGetIssuersOf(cert, issuers)
}

func (s *trustStoreChrome) GetTrust(cert *pki.ParsedCertificate) pki.CertificateTrust {
	return s.anchors.GetTrust(cert)
}

func (s *trustStoreChrome) GetTrustedMTCIssuerOf(cert *pki.ParsedCertificate) *pki.MTCAnchor {
	return s.anchors.GetTrustedMTCIssuerOf(cert)
}

func (s *trustStoreChrome) contains(cert *pki.ParsedCertificate) bool {
	return s.anchors.Contains(cert)
}

func (s *trustStoreChrome) containsMTCAnchor(anchor *pki.MTCAnchor) bool {
	return s.anchors.ContainsMTCAnchor(anchor)
}

func (s *trustStoreChrome) getCRSRootIDForClassicalCert(cert *pki.ParsedCertificate) int32 {
	anchor := s.getAnchorData(cert)
	if anchor == nil {
		return 0
	}
	return anchor.crsRootID
}

func (s *trustStoreChrome) getCRSRootIDForCert(path *pki.CertPathBuilderResultPath) int32 {
	if path.TrustAnchor.MTC != nil {
		return 0
	}
	return s.getCRSRootIDForClassicalCert(path.Certs[len(path.Certs)-1])
}

func (s *trustStoreChrome) getConstraintsForClassicalCert(cert *pki.ParsedCertificate) []chromeRootCertConstraints {
	if anchor := s.getAnchorData(cert); anchor != nil {
		return anchor.constraints
	}
	return nil
}

func (s *trustStoreChrome) getConstraintsForCert(path *pki.CertPathBuilderResultPath) []chromeRootCertConstraints {
	if path.TrustAnchor.MTC != nil {
		// kVerifyMTCs is disabled, so the compiled store has no MTC issuers.
		return nil
	}
	return s.getConstraintsForClassicalCert(path.Certs[len(path.Certs)-1])
}

// flat_tree::lower_bound and the equality check shared by find and operator[].
func (s *trustStoreChrome) findAnchorData(der []byte) (int, bool) {
	return sort.Find(len(s.anchorExtraData), func(i int) int {
		return bytes.Compare(der, s.anchorExtraData[i].der)
	})
}

// flat_map::operator[] preserves the original key on duplicate insertions.
func (s *trustStoreChrome) lookupOrInsertAnchorData(der []byte) *anchorExtraData {
	i, found := s.findAnchorData(der)
	if !found {
		s.anchorExtraData = append(s.anchorExtraData, anchorExtraDataEntry{})
		copy(s.anchorExtraData[i+1:], s.anchorExtraData[i:])
		s.anchorExtraData[i] = anchorExtraDataEntry{der: der}
	}
	return &s.anchorExtraData[i].data
}

func (s *trustStoreChrome) getAnchorData(cert *pki.ParsedCertificate) *anchorExtraData {
	i, found := s.findAnchorData(cert.Cert)
	if !found {
		return nil
	}
	return &s.anchorExtraData[i].data
}

func GetTrustAnchorIDsFromCompiledInRootStore() [][]byte {
	var ids [][]byte
	for _, anchor := range chromeRootCertList {
		if len(anchor.trustAnchorID) != 0 {
			ids = append(ids, bytes.Clone(anchor.trustAnchorID))
		}
	}
	return ids
}
