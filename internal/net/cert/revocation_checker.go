// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/internal/revocation_checker.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"crypto/sha256"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"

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

func checkCertRevocation(certs pki.ParsedCertificateList, targetCertIndex int, policy revocationPolicy, deadline time.Time,
	stapledOCSPResponse []byte, maxAgeSeconds *int64, currentTime time.Time,
	certErrors *pki.CertErrors, stapledOCSPVerifyResult *pki.OCSPVerifyResult) bool {
	cert := certs[targetCertIndex]
	var issuerCert *pki.ParsedCertificate
	if targetCertIndex+1 < len(certs) {
		issuerCert = certs[targetCertIndex+1]
	}
	timeNow := currentTime.Unix()

	// A stapled response is checked before consulting the online policy.
	if len(stapledOCSPResponse) > 0 && issuerCert != nil {
		var responseDetails pki.OCSPResponseStatus
		ocspStatus := pki.CheckOCSP(stapledOCSPResponse, cert, issuerCert, timeNow, maxAgeSeconds, &responseDetails)
		if stapledOCSPVerifyResult != nil {
			stapledOCSPVerifyResult.ResponseStatus = responseDetails
			stapledOCSPVerifyResult.RevocationStatus = ocspStatus
		}
		switch ocspStatus {
		case pki.OCSPRevoked:
			markCertificateRevoked(certErrors)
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
		for _, ocspURI := range cert.OCSPURIs {
			parsedOCSPURL := url.NewGURL(ocspURI)
			if !parsedOCSPURL.IsValid() || parsedOCSPURL.Scheme() != "http" {
				continue
			}
			foundRevocationInfo = true
			if !deadline.IsZero() && chromium.TimeTicksNow().After(deadline) {
				break
			}
		}
	}
	var crlDPExtension pki.ParsedExtension
	if policy.crlAllowed && cert.GetExtension(der.Input(pki.CRLDistributionPointsOID), &crlDPExtension) {
		var distributionPoints []pki.ParsedDistributionPoint
		if pki.ParseCrlDistributionPoints(crlDPExtension.Value, &distributionPoints) {
			for _, distributionPoint := range distributionPoints {
				if distributionPoint.CRLIssuer != nil {
					continue
				}
				if distributionPoint.Reasons != nil {
					continue
				}
				if distributionPoint.DistributionPointFullname == nil {
					continue
				}
				for _, crlURI := range distributionPoint.DistributionPointFullname.UniformResourceIdentifiers {
					parsedCRLURL := url.NewGURL(crlURI)
					if !parsedCRLURL.IsValid() || parsedCRLURL.Scheme() != "http" {
						continue
					}
					foundRevocationInfo = true
					if !deadline.IsZero() && chromium.TimeTicksNow().After(deadline) {
						break
					}
				}
			}
		}
	}
	if !foundRevocationInfo {
		if policy.allowMissingInfo {
			return true
		}
		certErrors.AddError(pki.ErrNoRevocationMechanism)
		return false
	}
	if policy.allowUnableToCheck {
		return true
	}
	certErrors.AddError(pki.ErrUnableToCheckRevocation)
	return false
}

func checkValidatedChainRevocation(certs pki.ParsedCertificateList, policy revocationPolicy, deadline time.Time,
	stapledLeafOCSPResponse []byte, currentTime time.Time, errs *pki.CertPathErrors, stapledOCSPVerifyResult *pki.OCSPVerifyResult) {
	if stapledOCSPVerifyResult != nil {
		*stapledOCSPVerifyResult = pki.OCSPVerifyResult{RevocationStatus: pki.OCSPUnknown}
	}
	for reverseI := 0; reverseI < len(certs); reverseI++ {
		i := len(certs) - reverseI - 1
		if reverseI == 0 {
			continue
		}
		var stapledOCSP []byte
		var out *pki.OCSPVerifyResult
		if i == 0 {
			stapledOCSP = stapledLeafOCSPResponse
			out = stapledOCSPVerifyResult
		}
		var maxAgeSeconds *int64
		if policy.enforceBaselineRequirements {
			age := maxRevocationIntermediateUpdateAge
			if i == 0 {
				age = maxRevocationLeafUpdateAge
			}
			maxAgeSeconds = &age
		}
		certOK := checkCertRevocation(certs, i, policy, deadline, stapledOCSP, maxAgeSeconds, currentTime,
			errs.GetErrorsForCert(i), out)
		if !certOK {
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
