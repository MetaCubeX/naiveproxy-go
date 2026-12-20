// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/internal/revocation_checker.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"crypto/sha256"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type revocationPolicy struct {
	checkRevocation, networkingAllowed, crlAllowed                    bool
	allowMissingInfo, allowUnableToCheck, enforceBaselineRequirements bool
}

const (
	maxRevocationLeafUpdateAge         int64 = 7 * 86400
	maxRevocationIntermediateUpdateAge int64 = 366 * 86400
)

func markCertificateRevoked(errs *pki.CertErrors) {
	errs.AddError(pki.ErrCertificateRevoked)
}

func checkCertRevocation(certs pki.ParsedCertificateList, i int, policy revocationPolicy, stapled []byte, maxAgeSeconds *int64, now int64,
	errs *pki.CertErrors, result *pki.OCSPVerifyResult) bool {
	cert := certs[i]
	var issuer *pki.ParsedCertificate
	if i+1 < len(certs) {
		issuer = certs[i+1]
	}
	if len(stapled) > 0 && issuer != nil {
		var details pki.OCSPResponseStatus
		status := pki.CheckOCSP(stapled, cert, issuer, now, maxAgeSeconds, &details)
		if result != nil {
			result.ResponseStatus = details
			result.RevocationStatus = status
		}
		switch status {
		case pki.OCSPRevoked:
			markCertificateRevoked(errs)
			return false
		case pki.OCSPGood:
			return true
		case pki.OCSPUnknown:
			break
		}
	}
	if !policy.checkRevocation {
		return true
	}
	// The proxy client has no CertNetFetcher. HTTP OCSP and CRL locations
	// still distinguish absent information from an unavailable check.
	foundRevocationInfo := false
	if cert.HasAuthorityInfoAccess {
		for _, uri := range cert.OCSPURIs {
			parsed := url.NewGURL(uri)
			if !parsed.IsValid() || parsed.Scheme() != "http" {
				continue
			}
			foundRevocationInfo = true
		}
	}
	var crlDPExtension pki.ParsedExtension
	if policy.crlAllowed && cert.GetExtension(der.Input(pki.CRLDistributionPointsOID), &crlDPExtension) {
		var points []pki.ParsedDistributionPoint
		if pki.ParseCrlDistributionPoints(crlDPExtension.Value, &points) {
			for _, point := range points {
				if point.CRLIssuer != nil {
					continue
				}
				if point.Reasons != nil {
					continue
				}
				if point.DistributionPointFullname == nil {
					continue
				}
				for _, uri := range point.DistributionPointFullname.UniformResourceIdentifiers {
					parsed := url.NewGURL(uri)
					if !parsed.IsValid() || parsed.Scheme() != "http" {
						continue
					}
					foundRevocationInfo = true
				}
			}
		}
	}
	if !foundRevocationInfo {
		if policy.allowMissingInfo {
			return true
		}
		errs.AddError(pki.ErrNoRevocationMechanism)
		return false
	}
	if policy.allowUnableToCheck {
		return true
	}
	errs.AddError(pki.ErrUnableToCheckRevocation)
	return false
}

func checkValidatedChainRevocation(certs pki.ParsedCertificateList, policy revocationPolicy, stapled []byte, now int64,
	errs *pki.CertPathErrors, result *pki.OCSPVerifyResult) {
	if result != nil {
		*result = pki.OCSPVerifyResult{RevocationStatus: pki.OCSPUnknown}
	}
	for reverse := 0; reverse < len(certs); reverse++ {
		i := len(certs) - reverse - 1
		if reverse == 0 {
			continue
		}
		var raw []byte
		var out *pki.OCSPVerifyResult
		if i == 0 {
			raw = stapled
			out = result
		}
		var maxAgeSeconds *int64
		if policy.enforceBaselineRequirements {
			age := maxRevocationIntermediateUpdateAge
			if i == 0 {
				age = maxRevocationLeafUpdateAge
			}
			maxAgeSeconds = &age
		}
		if !checkCertRevocation(certs, i, policy, raw, maxAgeSeconds, now, errs.GetErrorsForCert(i), out) {
			break
		}
	}
}

func checkChainRevocationUsingCRLSet(set *crlSet, certs pki.ParsedCertificateList, errs *pki.CertPathErrors) crlSetResult {
	var issuerSPKIHash [32]byte
	for reverse := 0; reverse < len(certs); reverse++ {
		i := len(certs) - reverse - 1
		cert := certs[i]
		isRoot := reverse == 0
		isTarget := i == 0
		spkiHash := sha256.Sum256(cert.TBS.SPKITLV)
		result := set.checkSPKI(spkiHash)
		if result != crlRevoked {
			result = set.checkSubject(cert.TBS.SubjectTLV, spkiHash)
		}
		if result != crlRevoked && !isRoot {
			result = set.checkSerial(cert.TBS.SerialNumber, issuerSPKIHash)
		}
		issuerSPKIHash = spkiHash
		switch result {
		case crlRevoked:
			markCertificateRevoked(errs.GetErrorsForCert(i))
			return crlRevoked
		case crlUnknown:
			break
		case crlGood:
			if isTarget && !set.isExpired() {
				return crlGood
			}
		}
	}
	return crlUnknown
}
