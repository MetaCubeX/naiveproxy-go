// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/verify_certificate_chain.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

const keyUsageBitKeyCertSign = 5

// The short-circuit flag is independent of the accumulated time, name,
// policy and EKU errors. An unusable signature stops the chain walk.
func (v *pathVerifier) basicCertificateProcessing(cert *ParsedCertificate, isTargetCert, isTargetCertIssuer bool,
	time der.GeneralizedTime, requiredKeyPurpose KeyPurpose, errors *CertErrors, shortcircuitChainValidation *bool) {
	*shortcircuitChainValidation = false
	if !verifySignatureAlgorithmsMatch(cert, errors) {
		if !errors.ContainsAnyErrorWithSeverity(SeverityHigh) {
			panic("signature algorithm mismatch without a certificate error")
		}
		*shortcircuitChainValidation = true
	}
	if cert.SignatureAlgorithm == nil ||
		!v.delegate.IsSignatureAlgorithmAcceptable(*cert.SignatureAlgorithm, errors) {
		*shortcircuitChainValidation = true
		errors.AddError(kUnacceptableSignatureAlgorithm)
		return
	}

	if v.workingPublicKey != nil {
		if !VerifySignedData(*cert.SignatureAlgorithm, cert.TbsCertificateTLV,
			cert.SignatureValue, v.workingPublicKey, v.delegate.GetVerifyCache()) {
			*shortcircuitChainValidation = true
			errors.AddError(kVerifySignedDataFailed)
		}
	} else if v.workingMTCAnchor != nil {
		if !isTargetCert {
			*shortcircuitChainValidation = true
			errors.AddError(kMaxPathLengthViolated)
		} else if !verifyMTC(cert, v.workingMTCAnchor, v.delegate) {
			*shortcircuitChainValidation = true
			errors.AddError(kVerifySignedDataFailed)
		}
	} else {
		*shortcircuitChainValidation = true
	}
	if *shortcircuitChainValidation {
		return
	}

	verifyTimeValidity(cert, time, errors)
	if cert.NormalizedIssuer != v.workingNormalizedIssuerName {
		errors.AddError(kSubjectDoesNotMatchIssuer)
	}
	if len(v.nameConstraintsList) != 0 && (!isSelfIssued(cert) || isTargetCert) {
		for _, nc := range v.nameConstraintsList {
			nc.IsPermittedCert(der.Input(cert.NormalizedSubject), cert.SubjectAltNames, errors)
		}
	}
	v.verifyPolicies(cert, isTargetCert, errors)
	verifyExtendedKeyUsage(cert, requiredKeyPurpose, errors, isTargetCert, isTargetCertIssuer)
}

func (v *pathVerifier) prepareForNextCertificate(cert *ParsedCertificate, purpose KeyPurpose, errors *CertErrors) {
	v.verifyPolicyMappings(cert, errors)
	v.workingNormalizedIssuerName = cert.NormalizedSubject
	v.workingPublicKey = v.parseAndCheckPublicKey(cert.TBS.SPKITLV, errors)
	v.workingMTCAnchor = nil
	if cert.NameConstraints != nil {
		v.nameConstraintsList = append(v.nameConstraintsList, cert.NameConstraints)
	}
	if !isSelfIssued(cert) {
		if v.explicitPolicy > 0 {
			v.explicitPolicy--
		}
		if v.policyMapping > 0 {
			v.policyMapping--
		}
		if v.inhibitAnyPolicy > 0 {
			v.inhibitAnyPolicy--
		}
	}
	v.applyPolicyConstraints(cert)
	if !cert.HasBasicConstraints {
		errors.AddError(kMissingBasicConstraints)
	} else if !cert.BasicConstraints.IsCA {
		errors.AddError(kBasicConstraintsIndicatesNotCa)
	}
	if !isSelfIssued(cert) {
		if v.maxPathLength == 0 {
			errors.AddError(kMaxPathLengthViolated)
		} else {
			v.maxPathLength--
		}
	}
	if cert.HasBasicConstraints && cert.BasicConstraints.HasPathLen && int(cert.BasicConstraints.PathLen) < v.maxPathLength {
		v.maxPathLength = int(cert.BasicConstraints.PathLen)
	}
	if cert.HasKeyUsage && !cert.KeyUsage.AssertsBit(keyUsageBitKeyCertSign) {
		errors.AddError(kKeyCertSignBitNotSet)
	}
	verifyNoUnconsumedCriticalExtensions(cert, errors, v.delegate.AcceptPreCertificates(), purpose)
}

func verifyTargetCertIsNotCA(cert *ParsedCertificate, purpose KeyPurpose, errors *CertErrors) {
	if cert.HasBasicConstraints && cert.BasicConstraints.IsCA {
		switch purpose {
		case AnyEKU:
		case ServerAuth, ClientAuth:
			errors.AddWarning(kTargetCertShouldNotBeCa)
		case ServerAuthStrict, ClientAuthStrict, ClientAuthStrictLeaf, ServerAuthStrictLeaf, RcsMlsClientAuth, C2PATimestamping, C2PAManifest:
			errors.AddError(kTargetCertShouldNotBeCa)
		}
	}
}

func (v *pathVerifier) wrapUp(cert *ParsedCertificate, purpose KeyPurpose, initial PolicySet, allowPrecertificate bool, errors *CertErrors) {
	if v.explicitPolicy > 0 {
		v.explicitPolicy--
	}
	if n := cert.PolicyConstraints.RequireExplicitPolicy; cert.HasPolicyConstraints && n != nil && *n == 0 {
		v.explicitPolicy = 0
	}
	verifyNoUnconsumedCriticalExtensions(cert, errors, allowPrecertificate, purpose)
	v.userConstrainedPolicySet = v.validPolicyGraph.getUserConstrainedPolicySet(initial)
	if v.explicitPolicy == 0 && len(v.userConstrainedPolicySet) == 0 {
		errors.AddError(kNoValidPolicy)
	}
	verifyTargetCertIsNotCA(cert, purpose, errors)
	v.parseAndCheckPublicKey(cert.TBS.SPKITLV, errors)
}

func (v *pathVerifier) applyTrustAnchorConstraints(cert *ParsedCertificate, purpose KeyPurpose, errors *CertErrors) {
	if cert.HasPolicyOIDs {
		v.verifyPolicies(cert, false, errors)
	}
	v.verifyPolicyMappings(cert, errors)
	v.applyPolicyConstraints(cert)
	if cert.HasKeyUsage && !cert.KeyUsage.AssertsBit(keyUsageBitKeyCertSign) {
		errors.AddError(kKeyCertSignBitNotSet)
	}
	verifyExtendedKeyUsage(cert, purpose, errors, false, false)
	if cert.NameConstraints != nil {
		v.nameConstraintsList = append(v.nameConstraintsList, cert.NameConstraints)
	}
	if cert.HasBasicConstraints {
		if !cert.BasicConstraints.IsCA {
			errors.AddError(kBasicConstraintsIndicatesNotCa)
		}
		if cert.BasicConstraints.HasPathLen {
			v.maxPathLength = int(cert.BasicConstraints.PathLen)
		}
	}
	verifyNoUnconsumedCriticalExtensions(cert, errors, false, purpose)
}

func (v *pathVerifier) processRootCertificate(cert *ParsedCertificate, trustAnchor TrustAnchor,
	time der.GeneralizedTime, requiredKeyPurpose KeyPurpose, errors *CertErrors, shortcircuitChainValidation *bool) {
	*shortcircuitChainValidation = false
	trust := trustAnchor.Trust
	switch trust.Type {
	case Unspecified, TrustedLeaf:
		errors.AddError(kCertIsNotTrustAnchor)
		*shortcircuitChainValidation = true
	case Distrusted:
		errors.AddError(kDistrustedByTrustStore)
		*shortcircuitChainValidation = true
	case TrustedAnchor, TrustedAnchorOrLeaf:
	default:
		errors.AddError(kInternalError)
		*shortcircuitChainValidation = true
	}
	if *shortcircuitChainValidation {
		return
	}

	if trust.EnforceAnchorExpiry {
		verifyTimeValidity(cert, time, errors)
	}
	if trust.EnforceAnchorConstraints {
		if trust.RequireAnchorBasicConstraints && !cert.HasBasicConstraints {
			switch cert.TBS.Version {
			case V1, V2:
			case V3:
				errors.AddError(kMissingBasicConstraints)
			}
		}
		v.applyTrustAnchorConstraints(cert, requiredKeyPurpose, errors)
	}

	mtcAnchor := trustAnchor.MTC
	if mtcAnchor != nil {
		v.workingMTCAnchor = mtcAnchor
	} else {
		v.workingPublicKey = v.parseAndCheckPublicKey(cert.TBS.SPKITLV, errors)
	}
	v.workingNormalizedIssuerName = cert.NormalizedSubject
}

func (v *pathVerifier) processSingleCertChain(cert *ParsedCertificate, trust CertificateTrust, time der.GeneralizedTime, purpose KeyPurpose, errors *CertErrors) {
	switch trust.Type {
	case Unspecified, TrustedAnchor:
		errors.AddError(kCertIsNotTrustAnchor)
		return
	case Distrusted:
		errors.AddError(kDistrustedByTrustStore)
		return
	case TrustedLeaf, TrustedAnchorOrLeaf:
	default:
		errors.AddError(kInternalError)
		return
	}
	v.parseAndCheckPublicKey(cert.TBS.SPKITLV, errors)
	if trust.RequireLeafSelfSigned {
		if !VerifyCertificateIsSelfSigned(cert, v.delegate.GetVerifyCache(), errors) {
			if !errors.ContainsAnyErrorWithSeverity(SeverityHigh) {
				errors.AddError(kInternalError)
			}
			return
		}
	}
	verifyTimeValidity(cert, time, errors)
	verifyExtendedKeyUsage(cert, purpose, errors, true, false)
	verifyNoUnconsumedCriticalExtensions(cert, errors, false, purpose)
}

func (v *pathVerifier) parseAndCheckPublicKey(spki der.Input, errors *CertErrors) *evp.PKey {
	var key *evp.PKey
	if !ParsePublicKey(spki, &key) {
		errors.AddError(kFailedParsingSpki)
		return nil
	}
	if !v.delegate.IsPublicKeyAcceptable(key, errors) {
		errors.AddError(kUnacceptablePublicKey)
	}
	return key
}

func (v *pathVerifier) run(certs ParsedCertificateList, lastCertTrust TrustAnchor,
	delegate VerifyCertificateChainDelegate, time der.GeneralizedTime,
	requiredKeyPurpose KeyPurpose, initialExplicitPolicy bool, userInitialPolicySet PolicySet,
	initialPolicyMappingInhibit, initialAnyPolicyInhibit bool,
	userConstrainedPolicySet *PolicySet, errors *CertPathErrors) {
	if delegate == nil || errors == nil {
		panic("missing certificate chain delegate or errors")
	}
	v.delegate = delegate
	if len(certs) == 0 {
		errors.GetOtherErrors().AddError(kChainIsEmpty)
		return
	}
	if len(certs) == 1 {
		v.processSingleCertChain(certs[0], lastCertTrust.Trust, time, requiredKeyPurpose,
			errors.GetErrorsForCert(0))
		return
	}
	n := len(certs) - 1
	v.validPolicyGraph.init()
	v.explicitPolicy = n + 1
	if initialExplicitPolicy {
		v.explicitPolicy = 0
	}
	v.inhibitAnyPolicy = n + 1
	if initialAnyPolicyInhibit {
		v.inhibitAnyPolicy = 0
	}
	v.policyMapping = n + 1
	if initialPolicyMappingInhibit {
		v.policyMapping = 0
	}
	v.maxPathLength = n

	for i := 0; i < len(certs); i++ {
		indexIntoCerts := len(certs) - i - 1
		isTargetCert := indexIntoCerts == 0
		isTargetCertIssuer := indexIntoCerts == 1
		isRootCert := i == 0
		cert := certs[indexIntoCerts]
		certErrors := errors.GetErrorsForCert(indexIntoCerts)

		if isRootCert {
			shortcircuitChainValidation := false
			v.processRootCertificate(cert, lastCertTrust, time, requiredKeyPurpose,
				certErrors, &shortcircuitChainValidation)
			if shortcircuitChainValidation {
				if !certErrors.ContainsAnyErrorWithSeverity(SeverityHigh) {
					panic("root verification stopped without a certificate error")
				}
				return
			}
			continue
		}

		shortcircuitChainValidation := false
		v.basicCertificateProcessing(cert, isTargetCert, isTargetCertIssuer, time,
			requiredKeyPurpose, certErrors, &shortcircuitChainValidation)
		if shortcircuitChainValidation {
			if !errors.ContainsAnyErrorWithSeverity(SeverityHigh) {
				panic("chain verification stopped without a certificate error")
			}
			return
		}

		if !isTargetCert {
			v.prepareForNextCertificate(cert, requiredKeyPurpose, certErrors)
		} else {
			v.wrapUp(cert, requiredKeyPurpose, userInitialPolicySet, delegate.AcceptPreCertificates(), certErrors)
		}
	}

	if userConstrainedPolicySet != nil {
		*userConstrainedPolicySet = v.userConstrainedPolicySet
	}
}

func VerifyCertificateChain(certs ParsedCertificateList, lastCertTrust TrustAnchor,
	delegate VerifyCertificateChainDelegate, time der.GeneralizedTime,
	requiredKeyPurpose KeyPurpose, initialExplicitPolicy bool, userInitialPolicySet PolicySet,
	initialPolicyMappingInhibit, initialAnyPolicyInhibit bool,
	userConstrainedPolicySet *PolicySet, errors *CertPathErrors) {
	var verifier pathVerifier
	verifier.run(certs, lastCertTrust, delegate, time, requiredKeyPurpose,
		initialExplicitPolicy, userInitialPolicySet, initialPolicyMappingInhibit,
		initialAnyPolicyInhibit, userConstrainedPolicySet, errors)
}
