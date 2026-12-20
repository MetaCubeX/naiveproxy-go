// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/internal/system_trust_store.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"errors"
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
)

var chrome trustStoreChrome
var loadOnce sync.Once
var loadError error

func initializeTrustStores() {
	var data chromeRootStoreData
	if !data.createFromCompiledRootStore() {
		loadError = errors.New("naive: cannot load embedded certificate authorities")
		return
	}
	chrome.init(&data)
}

type systemTrustStore struct {
	chrome       *trustStoreChrome
	stores       pki.TrustStoreCollection
	nonCRSStores pki.TrustStoreCollection
}

func (s *systemTrustStore) getTrustStore() pki.TrustStore { return &s.stores }

func (s *systemTrustStore) isKnownRoot(c *pki.ParsedCertificate) bool {
	return s.chrome.contains(c)
}

func (s *systemTrustStore) isKnownMTCAnchor(anchor *pki.MTCAnchor) bool {
	return s.chrome.containsMTCAnchor(anchor)
}

func (s *systemTrustStore) isLocallyTrustedRoot(c *pki.ParsedCertificate) bool {
	return s.nonCRSStores.GetTrust(c).IsTrustAnchor()
}

func (s *systemTrustStore) chromeRootStoreVersion() int64 { return s.chrome.version }

func (s *systemTrustStore) getChromeRootConstraints(path *pki.CertPathBuilderResultPath) []chromeRootCertConstraints {
	return s.chrome.getConstraintsForCert(path)
}

func (s *systemTrustStore) getCRSRootIDForCert(path *pki.CertPathBuilderResultPath) int32 {
	return s.chrome.getCRSRootIDForCert(path)
}

// TrustStoreUnix::AddCertificatesFromBytes takes the bytes supplied by
// the host instead of enumerating system certificate files.
func addCertificatesFromBytes(data []byte, store *pki.TrustStoreInMemory) bool {
	certs := createCertificateListFromBytes(data, formatAuto)
	certsOK := false
	for _, cert := range certs {
		var errs pki.CertErrors
		parsed := parseCertificateFromBuffer(cert.CertBuffers[0], &errs)
		if parsed != nil {
			if !store.Contains(parsed) {
				store.AddTrustAnchor(parsed)
			}
			certsOK = true
		}
	}
	return certsOK
}

func createSSLSystemTrustStoreChromeRoot(bundle []byte) (*systemTrustStore, error) {
	loadOnce.Do(initializeTrustStores)
	if loadError != nil {
		return nil, loadError
	}
	s := &systemTrustStore{chrome: &chrome}
	// An explicit RootCAs bundle replaces default trust anchors for this
	// verifier only. The compiled Chrome store still identifies public roots.
	// No certificates are read from system files or platform APIs.
	if bundle != nil {
		local := new(pki.TrustStoreInMemory)
		if !addCertificatesFromBytes(bundle, local) {
			return nil, errors.New("naive: no usable certificate in RootCAs")
		}
		s.stores.AddTrustStore(local)
		s.nonCRSStores.AddTrustStore(local)
	} else {
		s.stores.AddTrustStore(s.chrome)
	}
	return s, nil
}
