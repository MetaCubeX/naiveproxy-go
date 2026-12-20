// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/verify_certificate_chain.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"sort"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

type KeyPurpose int

const (
	AnyEKU KeyPurpose = iota
	ServerAuth
	ClientAuth
	ServerAuthStrict
	ServerAuthStrictLeaf
	ClientAuthStrict
	ClientAuthStrictLeaf
	RcsMlsClientAuth
	C2PATimestamping
	C2PAManifest
)

func isHandledCriticalExtension(extension ParsedExtension) bool {
	if extension.OID.Equal(der.Input(kBasicConstraintsOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kKeyUsageOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kExtKeyUsageOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kNameConstraintsOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kSubjectAltNameOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kCertificatePoliciesOid)) {
		var unusedPolicies []der.Input
		var unusedErrors CertErrors
		return ParseCertificatePoliciesExtensionOids(extension.Value, true, &unusedPolicies, &unusedErrors)
	}
	if extension.OID.Equal(der.Input(kPolicyMappingsOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kPolicyConstraintsOid)) {
		return true
	}
	if extension.OID.Equal(der.Input(kInhibitAnyPolicyOid)) {
		return true
	}
	return false
}

func verifyNoUnconsumedCriticalExtensions(cert *ParsedCertificate, errors *CertErrors,
	allowPrecertificate bool, keyPurpose KeyPurpose) {
	// Preserve the iteration order of the DER-keyed std::map.
	keys := make([]string, 0, len(cert.Extensions))
	for oid := range cert.Extensions {
		keys = append(keys, oid)
	}
	sort.Strings(keys)
	for _, key := range keys {
		extension := cert.Extensions[key]
		if extension.Critical {
			if keyPurpose == RcsMlsClientAuth {
				if extension.OID.Equal(der.Input(kRcsMlsParticipantInformation)) ||
					extension.OID.Equal(der.Input(kRcsMlsAcsParticipantInformation)) {
					continue
				}
			}
			if allowPrecertificate && extension.OID.Equal(der.Input(kCtPoisonOid)) {
				continue
			}
			if extension.OID.Equal(der.Input(kMSApplicationPoliciesOid)) && cert.HasExtendedKeyUsage {
				continue
			}
			if !isHandledCriticalExtension(extension) {
				errors.AddError(kUnconsumedCriticalExtension,
					CreateCertErrorParams2Der("oid", extension.OID, "value", extension.Value))
			}
		}
	}
}

func isSelfIssued(cert *ParsedCertificate) bool {
	return cert.NormalizedSubject == cert.NormalizedIssuer
}

func verifyTimeValidity(cert *ParsedCertificate, time der.GeneralizedTime, errors *CertErrors) {
	if time.Less(cert.TBS.ValidityNotBefore) {
		errors.AddError(kValidityFailedNotBefore)
	}
	if cert.TBS.ValidityNotAfter.Less(time) {
		errors.AddError(kValidityFailedNotAfter)
	}
}

func verifySignatureAlgorithmsMatch(cert *ParsedCertificate, errors *CertErrors) bool {
	a, b := cert.SignatureAlgorithmTLV, cert.TBS.SignatureAlgorithmTLV
	if a.Equal(b) {
		return true
	}
	alg1, ok := ParseSignatureAlgorithm(a)
	if !ok {
		errors.AddError(kUnacceptableSignatureAlgorithm)
		return false
	}
	alg2, ok := ParseSignatureAlgorithm(b)
	if !ok {
		errors.AddError(kUnacceptableSignatureAlgorithm)
		return false
	}
	if alg1 == alg2 {
		errors.AddWarning(kSignatureAlgorithmsDifferentEncoding, CreateCertErrorParams2Der("Certificate.algorithm", a, "TBSCertificate.signature", b))
		return true
	}
	errors.AddError(kSignatureAlgorithmMismatch, CreateCertErrorParams2Der("Certificate.algorithm", a, "TBSCertificate.signature", b))
	return false
}

func verifyExtendedKeyUsage(cert *ParsedCertificate, requiredKeyPurpose KeyPurpose, errors *CertErrors, isTargetCert, isTargetCertIssuer bool) {
	if requiredKeyPurpose == AnyEKU {
		return
	}
	var hasAnyEKU, hasServerAuthEKU, hasClientAuthEKU bool
	var hasCodeSigningEKU, hasTimeStampingEKU, hasOCSPSigningEKU bool
	var hasRcsMlsClientEKU, hasDocumentSigningEKU, hasEmailProtectionEKU bool
	ekuOIDCount := 0
	if cert.HasExtendedKeyUsage {
		for _, keyPurposeOID := range cert.ExtendedKeyUsage {
			ekuOIDCount++
			if keyPurposeOID.Equal(der.Input(kAnyEKU)) {
				hasAnyEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kServerAuth)) {
				hasServerAuthEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kClientAuth)) {
				hasClientAuthEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kCodeSigning)) {
				hasCodeSigningEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kTimeStamping)) {
				hasTimeStampingEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kOCSPSigning)) {
				hasOCSPSigningEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kRcsMlsClient)) {
				hasRcsMlsClientEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kEmailProtection)) {
				hasEmailProtectionEKU = true
			}
			if keyPurposeOID.Equal(der.Input(kDocumentSigning)) {
				hasDocumentSigningEKU = true
			}
		}
	}

	const digitalSignature = 0
	if requiredKeyPurpose == RcsMlsClientAuth {
		if isTargetCert && (!cert.HasKeyUsage || !cert.KeyUsage.AssertsBit(digitalSignature) ||
			len(cert.KeyUsage.Bytes()) != 1 || cert.KeyUsage.UnusedBits() != 7) {
			errors.AddError(kKeyUsageIncorrectForRcsMlsClient)
		}
		if !cert.HasExtendedKeyUsage {
			errors.AddError(kEkuNotPresent)
		} else if ekuOIDCount != 1 || !hasRcsMlsClientEKU {
			errors.AddError(kEkuIncorrectForRcsMlsClient)
		}
		return
	}
	if requiredKeyPurpose == C2PATimestamping {
		if isTargetCert {
			if !cert.HasExtendedKeyUsage {
				errors.AddError(kEkuNotPresent)
			}
			if hasAnyEKU || hasOCSPSigningEKU || hasDocumentSigningEKU ||
				hasEmailProtectionEKU || !hasTimeStampingEKU {
				errors.AddError(kEkuIncorrectForC2PATimeStamping)
			}
		}
		return
	}
	if requiredKeyPurpose == C2PAManifest {
		if isTargetCert {
			if !cert.HasExtendedKeyUsage {
				errors.AddError(kEkuNotPresent)
			}
			if !cert.HasKeyUsage || !cert.KeyUsage.AssertsBit(digitalSignature) ||
				hasAnyEKU || hasOCSPSigningEKU || hasTimeStampingEKU ||
				(!hasEmailProtectionEKU && !hasDocumentSigningEKU) {
				errors.AddError(kEkuIncorrectForC2PAManifest)
			}
		}
		return
	}
	if requiredKeyPurpose == ClientAuthStrictLeaf {
		if !isTargetCert {
			requiredKeyPurpose = ClientAuth
		} else {
			requiredKeyPurpose = ClientAuthStrict
		}
	}
	if requiredKeyPurpose == ServerAuthStrictLeaf {
		if !isTargetCert {
			requiredKeyPurpose = ServerAuth
		} else {
			requiredKeyPurpose = ServerAuthStrict
		}
	}
	addErrorIfStrict := func(id CertErrorID) {
		if requiredKeyPurpose == ServerAuthStrict || requiredKeyPurpose == ClientAuthStrict {
			errors.AddError(id)
		} else {
			errors.AddWarning(id)
		}
	}
	if isTargetCert {
		if !cert.HasExtendedKeyUsage {
			errors.AddWarning(kEkuNotPresent)
		} else {
			if hasCodeSigningEKU {
				addErrorIfStrict(kEkuHasProhibitedCodeSigning)
			}
			if hasOCSPSigningEKU {
				addErrorIfStrict(kEkuHasProhibitedOCSPSigning)
			}
			if hasTimeStampingEKU {
				addErrorIfStrict(kEkuHasProhibitedTimeStamping)
			}
		}
	} else if isTargetCertIssuer {
		if cert.HasExtendedKeyUsage {
			if hasCodeSigningEKU {
				addErrorIfStrict(kEkuHasProhibitedCodeSigning)
			}
			if hasTimeStampingEKU {
				addErrorIfStrict(kEkuHasProhibitedTimeStamping)
			}
		}
	}

	switch requiredKeyPurpose {
	case AnyEKU, ClientAuthStrictLeaf, ServerAuthStrictLeaf, RcsMlsClientAuth, C2PATimestamping, C2PAManifest:
		return
	case ServerAuth, ServerAuthStrict:
		if hasAnyEKU && !hasServerAuthEKU {
			if isTargetCert || isTargetCertIssuer {
				errors.AddWarning(kEkuLacksServerAuthButHasAnyEKU)
			} else {
				hasServerAuthEKU = true
			}
		}
		if isTargetCertIssuer && !cert.HasExtendedKeyUsage {
			hasServerAuthEKU = true
		}
		if requiredKeyPurpose == ServerAuth {
			if cert.HasExtendedKeyUsage && !hasServerAuthEKU && !hasAnyEKU {
				errors.AddError(kEkuLacksServerAuth)
			}
		} else if !hasServerAuthEKU {
			errors.AddError(kEkuLacksServerAuth)
		}
	case ClientAuth, ClientAuthStrict:
		if hasAnyEKU && !hasClientAuthEKU {
			if isTargetCert || isTargetCertIssuer {
				errors.AddWarning(kEkuLacksClientAuthButHasAnyEKU)
			} else {
				hasClientAuthEKU = true
			}
		}
		if requiredKeyPurpose == ClientAuth {
			if cert.HasExtendedKeyUsage && !hasClientAuthEKU && !hasAnyEKU {
				errors.AddError(kEkuLacksClientAuth)
			}
		} else if !hasClientAuthEKU {
			errors.AddError(kEkuLacksClientAuth)
		}
	}
}

// VerifyCertificateIsSelfSigned checks name equality and the signature only.
// As in BoringSSL, it does not apply a chain's algorithm policy or imply trust.
func VerifyCertificateIsSelfSigned(cert *ParsedCertificate, cache SignatureVerifyCache, errors *CertErrors) bool {
	if cert.NormalizedSubject != cert.NormalizedIssuer {
		if errors != nil {
			errors.AddError(kSubjectDoesNotMatchIssuer)
		}
		return false
	}
	if cert.SignatureAlgorithm == nil {
		if errors != nil {
			errors.AddError(kUnacceptableSignatureAlgorithm)
		}
		return false
	}
	if !VerifySignedDataWithSPKI(*cert.SignatureAlgorithm, cert.TbsCertificateTLV, cert.SignatureValue, cert.TBS.SPKITLV, cache) {
		if errors != nil {
			errors.AddError(kVerifySignedDataFailed)
		}
		return false
	}
	return true
}
