// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/path_builder.{h,cc} and include/openssl/pki/verify_error.h at ac39ea6853833c1f18fd23614091d11855e71752.

// Package pki parses certificates, builds candidate paths and verifies
// certificate chains.
package pki

import "github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"

type StatusCode int

const (
	PathVerified StatusCode = iota
	CertificateInvalidSignature
	CertificateUnsupportedKey
	CertificateUnsupportedSignatureAlgorithm
	CertificateRevoked
	CertificateNoRevocationMechanism
	CertificateUnableToCheckRevocation
	CertificateExpired
	CertificateNotYetValid
	CertificateNoMatchingEKU
	CertificateInvalid
	PathNotFound
	PathIterationCountExceeded
	PathDeadlineExceeded
	PathDepthLimitReached
	PathMultipleErrors
	VerificationFailure
)

type VerifyError struct {
	Index            int
	Code             StatusCode
	DiagnosticString string
}

func newVerifyError(code StatusCode, offset int, diagnostic string) VerifyError {
	return VerifyError{Index: offset, Code: code, DiagnosticString: diagnostic}
}

type CertPathBuilderResultPath struct {
	Certs                    ParsedCertificateList
	LastCertTrust            CertificateTrust
	TrustAnchor              TrustAnchor
	UserConstrainedPolicySet PolicySet
	DelegateData             any
	Errors                   CertPathErrors
}

func (p *CertPathBuilderResultPath) GetTrustedCert() *ParsedCertificate {
	if len(p.Certs) == 0 {
		return nil
	}
	switch p.LastCertTrust.Type {
	case TrustedAnchor, TrustedAnchorOrLeaf, TrustedLeaf:
		return p.Certs[len(p.Certs)-1]
	case Unspecified, Distrusted:
		return nil
	}
	return nil
}

func (p *CertPathBuilderResultPath) IsValid() bool {
	return p.GetTrustedCert() != nil && !p.Errors.ContainsHighSeverityErrors()
}

func (p *CertPathBuilderResultPath) GetVerifyError() VerifyError {
	errors := &p.Errors
	diagnostic := errors.ToDebugString(p.Certs)
	if !errors.ContainsHighSeverityErrors() {
		if p.GetTrustedCert() != nil {
			return newVerifyError(PathVerified, 0, diagnostic)
		} else {
			return newVerifyError(VerificationFailure, -1, diagnostic)
		}
	}
	if errors.ContainsError(kInternalError) || errors.ContainsError(kChainIsEmpty) {
		return newVerifyError(VerificationFailure, -1, diagnostic)
	}
	if errors.ContainsError(kDeadlineExceeded) {
		return newVerifyError(PathDeadlineExceeded, -1, diagnostic)
	}
	if errors.ContainsError(kIterationLimitExceeded) {
		return newVerifyError(PathIterationCountExceeded, -1, diagnostic)
	}
	if errors.ContainsError(kDepthLimitExceeded) {
		return newVerifyError(PathDepthLimitReached, -1, diagnostic)
	}
	depth := -1
	singleError, ok := errors.FindSingleHighSeverityError(&depth)
	if !ok {
		return newVerifyError(PathMultipleErrors, -1, diagnostic)
	}
	if singleError == kValidityFailedNotAfter {
		return newVerifyError(CertificateExpired, depth, diagnostic)
	}
	if singleError == kValidityFailedNotBefore {
		return newVerifyError(CertificateNotYetValid, depth, diagnostic)
	}
	if singleError == kDistrustedByTrustStore ||
		singleError == kCertIsNotTrustAnchor ||
		singleError == kMaxPathLengthViolated ||
		singleError == kSubjectDoesNotMatchIssuer ||
		singleError == kNoIssuersFound {
		return newVerifyError(PathNotFound, depth, diagnostic)
	}
	if singleError == kVerifySignedDataFailed {
		return newVerifyError(CertificateInvalidSignature, depth, diagnostic)
	}
	if singleError == kUnacceptableSignatureAlgorithm {
		return newVerifyError(CertificateUnsupportedSignatureAlgorithm, depth, diagnostic)
	}
	if singleError == kUnacceptablePublicKey {
		return newVerifyError(CertificateUnsupportedKey, depth, diagnostic)
	}
	if singleError == kEkuLacksServerAuth ||
		singleError == kEkuLacksServerAuthButHasAnyEKU ||
		singleError == kEkuLacksClientAuth ||
		singleError == kEkuLacksClientAuthButHasAnyEKU ||
		singleError == kEkuLacksClientAuthOrServerAuth {
		return newVerifyError(CertificateNoMatchingEKU, depth, diagnostic)
	}
	if singleError == kCertificateRevoked {
		return newVerifyError(CertificateRevoked, depth, diagnostic)
	}
	if singleError == kNoRevocationMechanism {
		return newVerifyError(CertificateNoRevocationMechanism, depth, diagnostic)
	}
	if singleError == kUnableToCheckRevocation {
		return newVerifyError(CertificateUnableToCheckRevocation, depth, diagnostic)
	}
	if depth < 0 {
		return newVerifyError(VerificationFailure, depth, diagnostic)
	}
	return newVerifyError(CertificateInvalid, depth, diagnostic)
}

type CertPathBuilderDelegate interface {
	VerifyCertificateChainDelegate
	CheckPathAfterVerification(builder *CertPathBuilder, path *CertPathBuilderResultPath)
	IsDeadlineExpired() bool
}

type CertPathBuilderResult struct {
	Paths                                    []*CertPathBuilderResultPath
	BestResultIndex                          int
	IterationCount, MaxDepthSeen             uint32
	ExceededIterationLimit, ExceededDeadline bool
}

func (r *CertPathBuilderResult) HasValidPath() bool { return r.GetBestValidPath() != nil }

func (r *CertPathBuilderResult) AnyPathContainsError(id CertErrorID) bool {
	for _, p := range r.Paths {
		if p.Errors.ContainsError(id) {
			return true
		}
	}
	return false
}

func (r *CertPathBuilderResult) GetBestPathVerifyError() VerifyError {
	if r.HasValidPath() {
		return r.GetBestValidPath().GetVerifyError()
	}
	if r.ExceededIterationLimit {
		return newVerifyError(PathIterationCountExceeded, -1, "Iteration count exceeded, could not find a trusted path.")
	}
	if r.ExceededDeadline {
		return newVerifyError(PathDeadlineExceeded, -1, "Deadline exceeded. Could not find a trusted path.")
	}
	if r.AnyPathContainsError(kDepthLimitExceeded) {
		return newVerifyError(PathDepthLimitReached, -1, "Depth limit reached. Could not find a trusted path.")
	}
	if len(r.Paths) == 0 {
		return newVerifyError(VerificationFailure, -1, "No paths in path builder result.")
	}
	return r.Paths[r.BestResultIndex].GetVerifyError()
}

func (r *CertPathBuilderResult) GetBestValidPath() *CertPathBuilderResultPath {
	p := r.GetBestPathPossiblyInvalid()
	if p != nil && p.IsValid() {
		return p
	}
	return nil
}

func (r *CertPathBuilderResult) GetBestPathPossiblyInvalid() *CertPathBuilderResultPath {
	// The only allowed empty result has index zero. All other indices
	// must pass the slice bounds check, as required by BSSL_CHECK.
	if len(r.Paths) == 0 && r.BestResultIndex == 0 {
		return nil
	}
	return r.Paths[r.BestResultIndex]
}

type CertPathBuilder struct {
	outResult                                            CertPathBuilderResult
	certPathIter                                         *certPathIter
	delegate                                             CertPathBuilderDelegate
	time                                                 der.GeneralizedTime
	keyPurpose                                           KeyPurpose
	initialExplicitPolicy                                bool
	userInitialPolicySet                                 PolicySet
	initialPolicyMappingInhibit, initialAnyPolicyInhibit bool
	maxIterationCount, maxPathBuildingDepth              uint32
	validPathLimit, validPathCount                       int
}

func NewCertPathBuilder(cert *ParsedCertificate, trustStore TrustStore, delegate CertPathBuilderDelegate,
	time der.GeneralizedTime, keyPurpose KeyPurpose, initialExplicitPolicy bool, userInitialPolicySet PolicySet,
	initialPolicyMappingInhibit, initialAnyPolicyInhibit bool) *CertPathBuilder {
	b := &CertPathBuilder{
		certPathIter:                newCertPathIter(cert, trustStore),
		delegate:                    delegate,
		time:                        time,
		keyPurpose:                  keyPurpose,
		initialExplicitPolicy:       initialExplicitPolicy,
		userInitialPolicySet:        make(PolicySet, len(userInitialPolicySet)),
		initialPolicyMappingInhibit: initialPolicyMappingInhibit,
		initialAnyPolicyInhibit:     initialAnyPolicyInhibit,
		maxIterationCount:           20,
		validPathLimit:              1,
	}
	for policy := range userInitialPolicySet {
		b.userInitialPolicySet[policy] = struct{}{}
	}
	if delegate == nil {
		panic("missing certificate path builder delegate")
	}
	b.AddCertIssuerSource(trustStore)
	return b
}

func (b *CertPathBuilder) AddCertIssuerSource(source CertIssuerSource) {
	b.certPathIter.addCertIssuerSource(source)
}

func (b *CertPathBuilder) SetIterationLimit(limit uint32) { b.maxIterationCount = limit }

func (b *CertPathBuilder) SetDepthLimit(limit uint32) { b.maxPathBuildingDepth = limit }

func (b *CertPathBuilder) SetValidPathLimit(limit int) { b.validPathLimit = limit }

func (b *CertPathBuilder) SetExploreAllPaths(explore bool) {
	if explore {
		b.validPathLimit = 0
	} else {
		b.validPathLimit = 1
	}
}

func (b *CertPathBuilder) Run() CertPathBuilderResult {
	var iterationCount uint32
	for {
		resultPath := new(CertPathBuilderResultPath)
		if !b.certPathIter.getNextPath(&resultPath.Certs, &resultPath.TrustAnchor,
			&resultPath.Errors, b.delegate, &iterationCount,
			b.maxIterationCount, b.maxPathBuildingDepth) {
			resultPath.LastCertTrust = resultPath.TrustAnchor.Trust
			if resultPath.Errors.ContainsError(kIterationLimitExceeded) {
				b.outResult.ExceededIterationLimit = true
			}
			if resultPath.Errors.ContainsError(kDeadlineExceeded) {
				b.outResult.ExceededDeadline = true
			}
			if len(resultPath.Certs) != 0 {
				if !resultPath.Errors.ContainsHighSeverityErrors() {
					resultPath.Errors.GetOtherErrors().AddError(kInternalError)
				}
				b.delegate.CheckPathAfterVerification(b, resultPath)
				b.addResultPath(resultPath)
			}
			b.outResult.IterationCount = iterationCount
			return b.outResult
		}

		resultPath.LastCertTrust = resultPath.TrustAnchor.Trust
		if resultPath.LastCertTrust.HasUnspecifiedTrust() {
			if !resultPath.Errors.ContainsHighSeverityErrors() {
				resultPath.Errors.GetOtherErrors().AddError(kInternalError)
			}
		} else {
			VerifyCertificateChain(resultPath.Certs, resultPath.TrustAnchor, b.delegate, b.time,
				b.keyPurpose, b.initialExplicitPolicy, b.userInitialPolicySet,
				b.initialPolicyMappingInhibit, b.initialAnyPolicyInhibit,
				&resultPath.UserConstrainedPolicySet, &resultPath.Errors)
		}

		b.delegate.CheckPathAfterVerification(b, resultPath)
		pathIsGood := resultPath.IsValid()
		b.addResultPath(resultPath)
		if pathIsGood {
			b.validPathCount++
			if b.validPathLimit > 0 && b.validPathCount == b.validPathLimit {
				b.outResult.IterationCount = iterationCount
				return b.outResult
			}
		}
	}
}

func (b *CertPathBuilder) addResultPath(resultPath *CertPathBuilderResultPath) {
	if !b.outResult.HasValidPath() {
		oldBestPath := b.outResult.GetBestPathPossiblyInvalid()
		if resultPath.IsValid() ||
			(!resultPath.LastCertTrust.HasUnspecifiedTrust() && oldBestPath != nil &&
				oldBestPath.LastCertTrust.HasUnspecifiedTrust()) {
			b.outResult.BestResultIndex = len(b.outResult.Paths)
		}
	}
	if uint32(len(resultPath.Certs)) > b.outResult.MaxDepthSeen {
		b.outResult.MaxDepthSeen = uint32(len(resultPath.Certs))
	}
	b.outResult.Paths = append(b.outResult.Paths, resultPath)
}
