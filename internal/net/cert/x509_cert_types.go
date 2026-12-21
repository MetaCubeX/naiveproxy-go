// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/x509_cert_types.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

// CertPrincipal is the subset of a distinguished name that Chromium exposes
// on an X509Certificate. PKI name normalization uses separate rules.
type CertPrincipal struct {
	CommonName            string
	LocalityName          string
	StateOrProvinceName   string
	CountryName           string
	OrganizationNames     []string
	OrganizationUnitNames []string
}

func (p *CertPrincipal) ParseDistinguishedName(berNameData der.Input, stringHandling pki.PrintableStringHandling) bool {
	var rdns pki.RDNSequence
	if !pki.ParseName(berNameData, &rdns) {
		return false
	}
	for _, rdn := range rdns {
		for _, nameAttribute := range rdn {
			if string(nameAttribute.Type) == pki.TypeCommonNameOID {
				if p.CommonName == "" && !nameAttribute.ValueAsStringWithUnsafeOptions(stringHandling, &p.CommonName) {
					return false
				}
			} else if string(nameAttribute.Type) == pki.TypeLocalityNameOID {
				if p.LocalityName == "" && !nameAttribute.ValueAsStringWithUnsafeOptions(stringHandling, &p.LocalityName) {
					return false
				}
			} else if string(nameAttribute.Type) == pki.TypeStateOrProvinceNameOID {
				if p.StateOrProvinceName == "" && !nameAttribute.ValueAsStringWithUnsafeOptions(stringHandling, &p.StateOrProvinceName) {
					return false
				}
			} else if string(nameAttribute.Type) == pki.TypeCountryNameOID {
				if p.CountryName == "" && !nameAttribute.ValueAsStringWithUnsafeOptions(stringHandling, &p.CountryName) {
					return false
				}
			} else if string(nameAttribute.Type) == pki.TypeOrganizationNameOID {
				var s string
				if !nameAttribute.ValueAsStringWithUnsafeOptions(stringHandling, &s) {
					return false
				}
				p.OrganizationNames = append(p.OrganizationNames, s)
			} else if string(nameAttribute.Type) == pki.TypeOrganizationUnitNameOID {
				var s string
				if !nameAttribute.ValueAsStringWithUnsafeOptions(stringHandling, &s) {
					return false
				}
				p.OrganizationUnitNames = append(p.OrganizationUnitNames, s)
			}
		}
	}
	return true
}

func (p *CertPrincipal) GetDisplayName() string {
	if p.CommonName != "" {
		return p.CommonName
	}
	if len(p.OrganizationNames) > 0 {
		return p.OrganizationNames[0]
	}
	if len(p.OrganizationUnitNames) > 0 {
		return p.OrganizationUnitNames[0]
	}
	return ""
}
