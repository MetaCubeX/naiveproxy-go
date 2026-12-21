// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/internal/trust_store_chrome.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"bytes"
	_ "embed"
	"errors"
	"sort"
	"sync"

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
	trustAnchors := make([]chromeRootAnchor, 0, len(certs))
	for _, certInfo := range certs {
		var cert []byte
		if certsAreStatic {
			cert = certInfo.rootCertDER
		} else {
			cert = bytes.Clone(certInfo.rootCertDER)
		}
		var errors pki.CertErrors
		parsed := parseCertificateFromBuffer(cert, &errors)
		if parsed == nil {
			return false
		}
		certConstraints := make([]chromeRootCertConstraints, 0, len(certInfo.constraints))
		for _, raw := range certInfo.constraints {
			constraint, ok := newChromeRootCertConstraints(raw)
			if !ok {
				return false
			}
			certConstraints = append(certConstraints, constraint)
		}
		trustAnchors = append(trustAnchors, chromeRootAnchor{
			certificate:              parsed,
			constraints:              certConstraints,
			enforceAnchorExpiry:      certInfo.enforceAnchorExpiry,
			enforceAnchorConstraints: certInfo.enforceAnchorConstraints,
			crsRootID:                certInfo.crsRootID,
		})
	}
	if len(trustAnchors) == 0 {
		return false
	}
	s.trustAnchors = trustAnchors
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

var compiledChrome struct {
	once  sync.Once
	store trustStoreChrome
	err   error
}

// The default TrustStoreChrome constructor reads the same static anchors
// for every client. Share the read-only result, keeping local roots and
// all verification state with the client.
func compiledTrustStoreChrome() (*trustStoreChrome, error) {
	compiledChrome.once.Do(func() {
		var data chromeRootStoreData
		if !data.createFromCompiledRootStore() {
			compiledChrome.err = errors.New("naive: cannot load embedded certificate authorities")
			return
		}
		compiledChrome.store.init(&data)
	})
	return &compiledChrome.store, compiledChrome.err
}

func (s *trustStoreChrome) init(rootStoreData *chromeRootStoreData) {
	s.anchorExtraData = make([]anchorExtraDataEntry, 0, len(rootStoreData.trustAnchors))
	for _, anchor := range rootStoreData.trustAnchors {
		if anchor.crsRootID != 0 || len(anchor.constraints) != 0 {
			// The map borrows its DER key, but AnchorExtraData owns a copy
			// of each constraint and both base::Version component vectors.
			var trustStoreAnchorData anchorExtraData
			trustStoreAnchorData.crsRootID = anchor.crsRootID
			trustStoreAnchorData.constraints = append([]chromeRootCertConstraints(nil), anchor.constraints...)
			for i := range trustStoreAnchorData.constraints {
				constraint := &trustStoreAnchorData.constraints[i]
				constraint.minVersion = append(base.Version(nil), constraint.minVersion...)
				constraint.maxVersionExclusive = append(base.Version(nil), constraint.maxVersionExclusive...)
			}
			*s.lookupOrInsertAnchorData(anchor.certificate.Cert) = trustStoreAnchorData
		}
		certificateTrust := pki.ForTrustAnchor()
		if anchor.enforceAnchorExpiry {
			certificateTrust = certificateTrust.WithEnforceAnchorExpiry(true)
		}
		if anchor.enforceAnchorConstraints {
			certificateTrust = certificateTrust.WithEnforceAnchorConstraints(true)
		}
		s.anchors.AddCertificate(anchor.certificate, certificateTrust)
	}
	s.version = rootStoreData.version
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
