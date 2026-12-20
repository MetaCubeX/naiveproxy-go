// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/ev_root_ca_metadata.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"sync"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
)

const maxOIDsPerCA = 2

type evMetadataEntry struct {
	fingerprint [32]byte
	policyOIDs  [maxOIDsPerCA]string
}

type evRootCAMetadata struct {
	evPolicy   map[[32]byte][]string
	policyOIDs pki.PolicySet
}

var evMetadata evRootCAMetadata
var evOnce sync.Once

func getEVRootCAMetadata() *evRootCAMetadata {
	evOnce.Do(func() { evMetadata.init(evRootCAMetadataList[:]) })
	return &evMetadata
}

func oidStringToDER(policy string) string {
	var cbb bs.CBB
	if !cbb.Init(32) || !cbb.AddASN1OIDFromText(policy) {
		return ""
	}
	return string(cbb.Data())
}

func (m *evRootCAMetadata) isEVPolicyOID(oid string) bool {
	_, ok := m.policyOIDs[oid]
	return ok
}

func (m *evRootCAMetadata) hasEVPolicyOID(fingerprint [32]byte, oid string) bool {
	for _, evOID := range m.evPolicy[fingerprint] {
		if evOID == oid {
			return true
		}
	}
	return false
}

func (m *evRootCAMetadata) init(roots []evMetadataEntry) {
	m.evPolicy = make(map[[32]byte][]string)
	m.policyOIDs = make(pki.PolicySet)
	for _, root := range roots {
		for _, policy := range root.policyOIDs {
			if policy == "" {
				break
			}
			policyDER := oidStringToDER(policy)
			if policyDER == "" {
				continue
			}
			m.evPolicy[root.fingerprint] = append(m.evPolicy[root.fingerprint], policyDER)
			m.policyOIDs[policyDER] = struct{}{}
		}
	}
}
