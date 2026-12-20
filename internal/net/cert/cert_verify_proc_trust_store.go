// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/cert_verify_proc_builtin.cc in NaiveProxy v154.0.8037.49-5.

package cert

import "github.com/metacubex/naiveproxy-go/internal/boringssl/pki"

// CertVerifyProcTrustStore is built once per verification, before the
// EV and DV attempts. The underlying stores are owned by the verifier.
type certVerifyProcTrustStore struct {
	system     *systemTrustStore
	additional *pki.TrustStoreInMemory
	stores     pki.TrustStoreCollection
}

func newCertVerifyProcTrustStore(system *systemTrustStore, additional *pki.TrustStoreInMemory) *certVerifyProcTrustStore {
	s := &certVerifyProcTrustStore{system: system, additional: additional}
	s.stores.AddTrustStore(additional)
	s.stores.AddTrustStore(system.getTrustStore())
	return s
}

func (s *certVerifyProcTrustStore) trustStore() pki.TrustStore { return &s.stores }

func (s *certVerifyProcTrustStore) isKnownRoot(cert *pki.ParsedCertificate) bool {
	return s.system.isKnownRoot(cert)
}

func (s *certVerifyProcTrustStore) isKnownMTCAnchor(anchor *pki.MTCAnchor) bool {
	return s.system.isKnownMTCAnchor(anchor)
}

func (s *certVerifyProcTrustStore) getChromeRootConstraints(path *pki.CertPathBuilderResultPath) []chromeRootCertConstraints {
	return s.system.getChromeRootConstraints(path)
}

func (s *certVerifyProcTrustStore) isNonChromeRootStoreTrustAnchor(cert *pki.ParsedCertificate) bool {
	return s.additional.GetTrust(cert).IsTrustAnchor() || s.system.isLocallyTrustedRoot(cert)
}

func (s *certVerifyProcTrustStore) getCRSRootIDForCert(path *pki.CertPathBuilderResultPath) int32 {
	return s.system.getCRSRootIDForCert(path)
}

func (s *certVerifyProcTrustStore) chromeRootStoreVersion() int64 {
	return s.system.chromeRootStoreVersion()
}
