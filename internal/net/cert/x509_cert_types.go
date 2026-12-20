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

func (p *CertPrincipal) ParseDistinguishedName(name der.Input, handling pki.PrintableStringHandling) bool {
	var rdns pki.RDNSequence
	if !pki.ParseName(name, &rdns) {
		return false
	}
	for _, rdn := range rdns {
		for _, a := range rdn {
			switch string(a.Type) {
			case "\x55\x04\x03":
				if p.CommonName == "" && !a.ValueAsStringWithUnsafeOptions(handling, &p.CommonName) {
					return false
				}
			case "\x55\x04\x07":
				if p.LocalityName == "" && !a.ValueAsStringWithUnsafeOptions(handling, &p.LocalityName) {
					return false
				}
			case "\x55\x04\x08":
				if p.StateOrProvinceName == "" && !a.ValueAsStringWithUnsafeOptions(handling, &p.StateOrProvinceName) {
					return false
				}
			case "\x55\x04\x06":
				if p.CountryName == "" && !a.ValueAsStringWithUnsafeOptions(handling, &p.CountryName) {
					return false
				}
			case "\x55\x04\x0a":
				var s string
				if !a.ValueAsStringWithUnsafeOptions(handling, &s) {
					return false
				}
				p.OrganizationNames = append(p.OrganizationNames, s)
			case "\x55\x04\x0b":
				var s string
				if !a.ValueAsStringWithUnsafeOptions(handling, &s) {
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
