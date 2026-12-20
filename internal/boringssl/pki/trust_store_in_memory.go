// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/trust_store_in_memory.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

type trustEntry struct {
	cert  *ParsedCertificate
	trust CertificateTrust
}

type TrustStoreInMemory struct {
	TrustStoreBase
	entries           map[string][]trustEntry
	trustedMTCAnchors map[string]*MTCAnchor
	distrustedSPKIs   map[string]struct{}
}

func (s *TrustStoreInMemory) IsEmpty() bool {
	return len(s.entries) == 0 && len(s.trustedMTCAnchors) == 0
}

// As in TrustStoreInMemory::Clear, SPKI distrust entries survive Clear.
func (s *TrustStoreInMemory) Clear() {
	s.entries = nil
	s.trustedMTCAnchors = nil
}

func (s *TrustStoreInMemory) AddTrustAnchor(c *ParsedCertificate) {
	s.AddCertificate(c, ForTrustAnchor())
}

func (s *TrustStoreInMemory) AddTrustAnchorWithExpiration(c *ParsedCertificate) {
	s.AddCertificate(c, ForTrustAnchor().WithEnforceAnchorExpiry(true))
}

func (s *TrustStoreInMemory) AddTrustAnchorWithConstraints(c *ParsedCertificate) {
	s.AddCertificate(c, ForTrustAnchor().WithEnforceAnchorConstraints(true))
}

func (s *TrustStoreInMemory) AddDistrustedCertificateForTest(c *ParsedCertificate) {
	s.AddCertificate(c, ForDistrusted())
}

func (s *TrustStoreInMemory) AddDistrustedCertificateBySPKI(spki string) {
	if s.distrustedSPKIs == nil {
		s.distrustedSPKIs = make(map[string]struct{})
	}
	s.distrustedSPKIs[spki] = struct{}{}
}

func (s *TrustStoreInMemory) AddCertificateWithUnspecifiedTrust(c *ParsedCertificate) {
	s.AddCertificate(c, ForUnspecified())
}

func (s *TrustStoreInMemory) AddMTCTrustAnchor(anchor *MTCAnchor) bool {
	if !anchor.IsValid() {
		return false
	}
	subject := anchor.NormalizedSubject()
	if _, ok := s.trustedMTCAnchors[subject]; ok {
		return false
	}
	if s.trustedMTCAnchors == nil {
		s.trustedMTCAnchors = make(map[string]*MTCAnchor)
	}
	s.trustedMTCAnchors[subject] = anchor
	return true
}

func (s *TrustStoreInMemory) SyncGetIssuersOf(cert *ParsedCertificate, issuers *ParsedCertificateList) {
	for _, entry := range s.entries[cert.NormalizedIssuer] {
		*issuers = append(*issuers, entry.cert)
	}
}

func (s *TrustStoreInMemory) GetTrust(cert *ParsedCertificate) CertificateTrust {
	if _, ok := s.distrustedSPKIs[string(cert.TBS.SPKITLV)]; ok {
		return ForDistrusted()
	}
	if e := s.getEntry(cert); e != nil {
		return e.trust
	}
	return ForUnspecified()
}

func (s *TrustStoreInMemory) GetTrustedMTCIssuerOf(cert *ParsedCertificate) *MTCAnchor {
	return s.trustedMTCAnchors[cert.NormalizedIssuer]
}

func (s *TrustStoreInMemory) Contains(cert *ParsedCertificate) bool { return s.getEntry(cert) != nil }

func (s *TrustStoreInMemory) ContainsMTCAnchor(anchor *MTCAnchor) bool {
	return s.trustedMTCAnchors[anchor.NormalizedSubject()] != nil
}

func (s *TrustStoreInMemory) AddCertificate(cert *ParsedCertificate, trust CertificateTrust) {
	if s.entries == nil {
		s.entries = make(map[string][]trustEntry)
	}
	subject := cert.NormalizedSubject
	s.entries[subject] = append(s.entries[subject], trustEntry{cert, trust})
}

func (s *TrustStoreInMemory) getEntry(cert *ParsedCertificate) *trustEntry {
	group := s.entries[cert.NormalizedSubject]
	for i := range group {
		if cert == group[i].cert || cert.Cert.Equal(group[i].cert.Cert) {
			return &group[i]
		}
	}
	return nil
}
