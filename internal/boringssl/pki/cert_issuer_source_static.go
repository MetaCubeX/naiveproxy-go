// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/cert_issuer_source_static.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

// Chromium's libc++ inserts after the last equivalent key (see
// __hash_table::__node_insert_multi_prepare). Keep equal_range in insertion
// order here and in TrustStoreInMemory, including tied path candidates.
type CertIssuerSourceStatic struct {
	intermediates map[string]ParsedCertificateList
}

func (s *CertIssuerSourceStatic) AddCert(cert *ParsedCertificate) {
	if s.intermediates == nil {
		s.intermediates = make(map[string]ParsedCertificateList)
	}
	subject := cert.NormalizedSubject
	s.intermediates[subject] = append(s.intermediates[subject], cert)
}

func (s *CertIssuerSourceStatic) Clear() { s.intermediates = nil }

func (s *CertIssuerSourceStatic) Certs() ParsedCertificateList {
	var out ParsedCertificateList
	for _, group := range s.intermediates {
		out = append(out, group...)
	}
	return out
}

func (s *CertIssuerSourceStatic) SyncGetIssuersOf(cert *ParsedCertificate, issuers *ParsedCertificateList) {
	*issuers = append(*issuers, s.intermediates[cert.NormalizedIssuer]...)
}

func (s *CertIssuerSourceStatic) AsyncGetIssuersOf(cert *ParsedCertificate, out *IssuerRequest) {
	*out = nil
}
