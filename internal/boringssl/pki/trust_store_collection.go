// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/trust_store_collection.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

type TrustStoreCollection struct {
	TrustStoreBase
	stores []TrustStore
}

func (s *TrustStoreCollection) AddTrustStore(store TrustStore) {
	if store == nil {
		panic("nil trust store")
	}
	s.stores = append(s.stores, store)
}

func (s *TrustStoreCollection) SyncGetIssuersOf(cert *ParsedCertificate, issuers *ParsedCertificateList) {
	for _, store := range s.stores {
		store.SyncGetIssuersOf(cert, issuers)
	}
}

func (s *TrustStoreCollection) GetTrust(cert *ParsedCertificate) CertificateTrust {
	result := ForUnspecified()
	for _, store := range s.stores {
		trust := store.GetTrust(cert)
		if !trust.HasUnspecifiedTrust() {
			result = trust
			if result.IsDistrusted() {
				break
			}
		}
	}
	return result
}

func (s *TrustStoreCollection) GetTrustedMTCIssuerOf(cert *ParsedCertificate) *MTCAnchor {
	for _, store := range s.stores {
		if anchor := store.GetTrustedMTCIssuerOf(cert); anchor != nil {
			return anchor
		}
	}
	return nil
}
