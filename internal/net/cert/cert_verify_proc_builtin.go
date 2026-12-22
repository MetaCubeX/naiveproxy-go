// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/cert_verify_proc_builtin.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"context"
	"crypto/sha256"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/base/version_info"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

const (
	maxVerificationTime                                = 60 * time.Second
	perAttemptMinVerificationTimeLimit                 = 5 * time.Second
	minRSAModulusLengthBits                            = 1024
	pathBuilderIterationLimit                          = 20
	pathLacksEVPolicy                  pki.CertErrorID = "Path does not have an EV policy"
	certValidityTooLong                pki.CertErrorID = "Cert validity too long"
	chromeRootConstraintsFailed        pki.CertErrorID = "Path does not satisfy CRS constraints"
	ctRequirementsNotMet               pki.CertErrorID = "Path does not meet CT requirements"
)

func noRevocationChecking() revocationPolicy {
	return revocationPolicy{
		checkRevocation: false, networkingAllowed: false, crlAllowed: false,
		allowMissingInfo: true, allowUnableToCheck: true, enforceBaselineRequirements: false,
	}
}

func getEVPolicyOIDs(evMetadata *evRootCAMetadata, cert *pki.ParsedCertificate) pki.PolicySet {
	set := make(pki.PolicySet)
	if !cert.HasPolicyOIDs {
		return set
	}
	for _, oid := range cert.PolicyOIDs {
		if evMetadata.isEVPolicyOID(string(oid)) {
			set[string(oid)] = struct{}{}
		}
	}
	return set
}

func isEVCandidate(evMetadata *evRootCAMetadata, cert *pki.ParsedCertificate) bool {
	oids := getEVPolicyOIDs(evMetadata, cert)
	return len(oids) != 0
}

func appendPublicKeyHashes(path *pki.CertPathBuilderResultPath, hashes *[][32]byte) {
	for _, cert := range path.Certs {
		*hashes = append(*hashes, sha256.Sum256(cert.TBS.SPKITLV))
	}
}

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

type verificationType int

const (
	verificationEV verificationType = iota
	verificationDV
)

type pathBuilderDelegateDataImpl struct {
	stapledOCSPVerifyResult pki.OCSPVerifyResult
	scts                    []SignedCertificateTimestampAndStatus
	ctPolicyCompliance      CTPolicyCompliance
	ctRequirementStatus     ctRequirementsStatus
}

// PathBuilderDelegateDataImpl::Get.
func getPathBuilderDelegateData(path *pki.CertPathBuilderResultPath) *pathBuilderDelegateDataImpl {
	data, _ := path.DelegateData.(*pathBuilderDelegateDataImpl)
	return data
}

// PathBuilderDelegateDataImpl::GetOrCreate.
func getOrCreatePathBuilderDelegateData(path *pki.CertPathBuilderResultPath) *pathBuilderDelegateDataImpl {
	if path.DelegateData == nil {
		path.DelegateData = &pathBuilderDelegateDataImpl{
			stapledOCSPVerifyResult: pki.OCSPVerifyResult{RevocationStatus: pki.OCSPUnknown},
			ctPolicyCompliance:      CTPolicyComplianceDetailsNotAvailable,
			ctRequirementStatus:     ctNotRequired,
		}
	}
	return path.DelegateData.(*pathBuilderDelegateDataImpl)
}

type pathBuilderDelegateImpl struct {
	pki.SimplePathBuilderDelegate
	hostname                     string
	crlSet                       *crlSet
	ctVerifier                   doNothingCTVerifier
	ctPolicyEnforcer             defaultCTPolicyEnforcer
	verificationType             verificationType
	flags                        uint32
	trustStore                   *certVerifyProcTrustStore
	stapledLeafOCSPResponse      []byte
	sctListFromTLSExtension      []byte
	evMetadata                   *evRootCAMetadata
	deadline                     time.Time
	currentTime                  time.Time
	checkedRevocationForSomePath *bool
	ctx                          context.Context
}

func newPathBuilderDelegateImpl(ctx context.Context, hostname string, set *crlSet, typ verificationType, flags uint32,
	trustStore *certVerifyProcTrustStore, stapledLeafOCSPResponse, sctListFromTLSExtension []byte,
	evMetadata *evRootCAMetadata, deadline, currentTime time.Time, checkedRevocationForSomePath *bool) *pathBuilderDelegateImpl {
	return &pathBuilderDelegateImpl{
		SimplePathBuilderDelegate: pki.SimplePathBuilderDelegate{
			MinRSAModulusLengthBits: minRSAModulusLengthBits,
			DigestPolicy:            pki.Strong,
		},
		hostname:                     hostname,
		crlSet:                       set,
		verificationType:             typ,
		flags:                        flags,
		trustStore:                   trustStore,
		stapledLeafOCSPResponse:      stapledLeafOCSPResponse,
		sctListFromTLSExtension:      sctListFromTLSExtension,
		evMetadata:                   evMetadata,
		deadline:                     deadline,
		currentTime:                  currentTime,
		checkedRevocationForSomePath: checkedRevocationForSomePath,
		ctx:                          ctx,
	}
}

func (d *pathBuilderDelegateImpl) CheckPathAfterVerification(b *pki.CertPathBuilder, path *pki.CertPathBuilderResultPath) {
	d.checkPathAfterVerificationImpl(b, path)
}

func (d *pathBuilderDelegateImpl) checkPathAfterVerificationImpl(_ *pki.CertPathBuilder, path *pki.CertPathBuilderResultPath) {
	delegateData := getOrCreatePathBuilderDelegateData(path)
	var certForCTVerify *X509Certificate
	if path.TrustAnchor.MTC == nil {
		var intermediates [][]byte
		if len(path.Certs) > 1 {
			intermediates = append(intermediates, path.Certs[1].Cert)
		}
		certForCTVerify = createFromBuffer(path.Certs[0].Cert, intermediates)
		d.ctVerifier.verify(certForCTVerify, d.stapledLeafOCSPResponse, d.sctListFromTLSExtension,
			d.currentTime, &delegateData.scts)
	}
	// The client configures no additional constrained trust anchors.
	d.checkChromeRootConstraints(path)
	if !path.IsValid() {
		return
	}
	if d.verificationType == verificationEV {
		if !d.conformsToEVPolicy(path) {
			path.Errors.GetErrorsForCert(0).AddError(pathLacksEVPolicy)
			return
		}
	}
	policy := d.chooseRevocationPolicy(path.Certs)
	switch checkChainRevocationUsingCRLSet(d.crlSet, path.Certs, &path.Errors) {
	case crlRevoked:
		return
	case crlGood:
		break
	case crlUnknown:
		break
	}
	if path.TrustAnchor.MTC != nil {
		// The compiled store has no MTC signer data for CheckMTCRevocationAndPolicy.
		return
	}
	if policy.checkRevocation {
		*d.checkedRevocationForSomePath = true
	}
	checkValidatedChainRevocation(path.Certs, policy, d.deadline, d.stapledLeafOCSPResponse, d.currentTime,
		&path.Errors, &delegateData.stapledOCSPVerifyResult)
	d.checkCertificateTransparency(path, certForCTVerify, delegateData)
}

func (d *pathBuilderDelegateImpl) checkCertificateTransparency(path *pki.CertPathBuilderResultPath, certForCTVerify *X509Certificate, delegateData *pathBuilderDelegateDataImpl) {
	if !d.ctPolicyEnforcer.isCTEnabled() {
		return
	}
	var verifiedSCTs []*signedCertificateTimestamp
	for _, sctAndStatus := range delegateData.scts {
		if sctAndStatus.status == sctStatusOK {
			verifiedSCTs = append(verifiedSCTs, sctAndStatus.sct)
		}
	}
	delegateData.ctPolicyCompliance = d.ctPolicyEnforcer.checkCompliance(certForCTVerify, verifiedSCTs, d.currentTime)
	var publicKeyHashes [][32]byte
	appendPublicKeyHashes(path, &publicKeyHashes)
	isIssuedByKnownRoot := false
	if trustedCert := path.GetTrustedCert(); trustedCert != nil {
		isIssuedByKnownRoot = d.trustStore.isKnownRoot(trustedCert)
	}
	delegateData.ctRequirementStatus = checkCTRequirements(d.hostname, isIssuedByKnownRoot, publicKeyHashes, certForCTVerify, delegateData.ctPolicyCompliance)
	if delegateData.ctRequirementStatus == ctRequirementsNotMetStatus {
		path.Errors.GetErrorsForCert(0).AddError(ctRequirementsNotMet)
	}
}

func (d *pathBuilderDelegateImpl) validSCTs(scts []SignedCertificateTimestampAndStatus) []*signedCertificateTimestamp {
	var valid []*signedCertificateTimestamp
	for _, item := range scts {
		if item.status != sctStatusOK {
			continue
		}
		at := d.ctPolicyEnforcer.getLogDisqualificationTime(item.sct.logID)
		if at != nil && !d.currentTime.Before(*at) {
			continue
		}
		valid = append(valid, item.sct)
	}
	return valid
}

func (d *pathBuilderDelegateImpl) checkPathSatisfiesChromeRootConstraint(path *pki.CertPathBuilderResultPath, constraint chromeRootCertConstraints) bool {
	delegateData := getOrCreatePathBuilderDelegateData(path)
	if d.ctPolicyEnforcer.isCTEnabled() && d.ctPolicyEnforcer.isLogDataTimely(d.currentTime) {
		if constraint.sctNotAfter != 0 {
			foundMatchingSCT := false
			for _, sct := range d.validSCTs(delegateData.scts) {
				if !sct.timestamp.After(time.Unix(constraint.sctNotAfter, 0)) {
					foundMatchingSCT = true
					break
				}
			}
			if !foundMatchingSCT {
				return false
			}
		}
	}
	if constraint.minVersion != nil && version_info.GetVersion().CompareTo(constraint.minVersion) < 0 {
		return false
	}
	if constraint.maxVersionExclusive != nil && version_info.GetVersion().CompareTo(constraint.maxVersionExclusive) >= 0 {
		return false
	}
	return true
}

func (d *pathBuilderDelegateImpl) checkChromeRootConstraints(path *pki.CertPathBuilderResultPath) {
	if d.trustStore.isNonChromeRootStoreTrustAnchor(path.Certs[len(path.Certs)-1]) {
		return
	}
	if constraints := d.trustStore.getChromeRootConstraints(path); len(constraints) != 0 {
		found := false
		for _, constraint := range constraints {
			if d.checkPathSatisfiesChromeRootConstraint(path, constraint) {
				found = true
			}
		}
		if !found {
			path.Errors.GetOtherErrors().AddError(chromeRootConstraintsFailed)
		}
	}
}

func (d *pathBuilderDelegateImpl) chooseRevocationPolicy(certs pki.ParsedCertificateList) revocationPolicy {
	if d.flags&procVerifyDisableNetworkFetches != 0 {
		return noRevocationChecking()
	}
	if d.flags&procVerifyRevCheckingRequiredLocalAnchors != 0 && len(certs) != 0 && !d.trustStore.isKnownRoot(certs[len(certs)-1]) {
		return revocationPolicy{
			checkRevocation: true, networkingAllowed: true, crlAllowed: true,
			allowMissingInfo: false, allowUnableToCheck: false, enforceBaselineRequirements: false,
		}
	}
	if d.flags&procVerifyRevCheckingEnabled != 0 {
		isKnownRoot := len(certs) != 0 && d.trustStore.isKnownRoot(certs[len(certs)-1])
		return revocationPolicy{
			checkRevocation: true, networkingAllowed: true, crlAllowed: !isKnownRoot,
			allowMissingInfo: true, allowUnableToCheck: true, enforceBaselineRequirements: isKnownRoot,
		}
	}
	return noRevocationChecking()
}

func (d *pathBuilderDelegateImpl) conformsToEVPolicy(path *pki.CertPathBuilderResultPath) bool {
	root := path.GetTrustedCert()
	if root == nil {
		return false
	}
	rootFingerprint := sha256.Sum256(root.Cert)
	for oid := range path.UserConstrainedPolicySet {
		if d.evMetadata.hasEVPolicyOID(rootFingerprint, oid) {
			return true
		}
	}
	return false
}

func (d *pathBuilderDelegateImpl) IsDeadlineExpired() bool {
	if d.ctx.Err() != nil {
		return true
	}
	return !d.deadline.IsZero() && chromium.TimeTicksNow().After(d.deadline)
}

func parseCertificateFromBuffer(buf []byte, errs *pki.CertErrors) *pki.ParsedCertificate {
	return pki.CreateParsedCertificateFromBuffer(buf, defaultParseCertificateOptions(), errs)
}

func addIntermediatesToIssuerSource(x509Cert *X509Certificate, intermediates *pki.CertIssuerSourceStatic) {
	for _, intermediate := range x509Cert.CertBuffers[1:] {
		cert := parseCertificateFromBuffer(intermediate, nil)
		if cert != nil {
			intermediates.AddCert(cert)
		}
	}
}

func mapPathBuilderErrorsToCertStatus(errs *pki.CertPathErrors, status *CertStatus) {
	if !errs.ContainsHighSeverityErrors() {
		return
	}
	has := errs.ContainsError
	if has(pki.ErrCertificateRevoked) {
		*status |= CERT_STATUS_REVOKED
	}
	if has(pki.ErrNoRevocationMechanism) {
		*status |= CERT_STATUS_NO_REVOCATION_MECHANISM
	}
	if has(pki.ErrUnableToCheckRevocation) {
		*status |= CERT_STATUS_UNABLE_TO_CHECK_REVOCATION
	}
	if has(pki.ErrUnacceptablePublicKey) {
		*status |= CERT_STATUS_WEAK_KEY
	}
	if has(pki.ErrValidityFailedNotAfter) || has(pki.ErrValidityFailedNotBefore) {
		*status |= CERT_STATUS_DATE_INVALID
	}
	if has(certValidityTooLong) {
		*status |= CERT_STATUS_VALIDITY_TOO_LONG
	}
	if has(pki.ErrDistrustedByTrustStore) ||
		has(pki.ErrVerifySignedDataFailed) ||
		has(pki.ErrNoIssuersFound) ||
		has(pki.ErrSubjectDoesNotMatchIssuer) ||
		has(pki.ErrDeadlineExceeded) ||
		has(pki.ErrIterationLimitExceeded) ||
		has(chromeRootConstraintsFailed) {
		*status |= CERT_STATUS_AUTHORITY_INVALID
	}
	if has(ctRequirementsNotMet) {
		*status |= CERT_STATUS_CERTIFICATE_TRANSPARENCY_REQUIRED
	}
	if !IsCertStatusError(*status) {
		*status |= CERT_STATUS_INVALID
	}
}

func createVerifiedCertChain(targetCert *X509Certificate, path *pki.CertPathBuilderResultPath) *X509Certificate {
	var intermediates [][]byte
	for i := 1; i < len(path.Certs); i++ {
		intermediates = append(intermediates, path.Certs[i].Cert)
	}
	return targetCert.cloneWithDifferentIntermediates(intermediates)
}

func tryBuildPath(ctx context.Context, target *pki.ParsedCertificate, intermediates *pki.CertIssuerSourceStatic, hostname string,
	trustStore *certVerifyProcTrustStore, derVerificationTime der.GeneralizedTime, currentTime, deadline time.Time,
	typ verificationType, flags uint32, ocspResponse, sctList []byte, evMetadata *evRootCAMetadata, checkedRevocation *bool) pki.CertPathBuilderResult {
	var userInitialPolicySet pki.PolicySet
	if typ == verificationEV {
		userInitialPolicySet = getEVPolicyOIDs(evMetadata, target)
	} else {
		userInitialPolicySet = pki.PolicySet{pki.AnyPolicyOID: {}}
	}
	pathBuilderDelegate := newPathBuilderDelegateImpl(ctx, hostname, &builtinCRLSet, typ, flags, trustStore,
		ocspResponse, sctList, evMetadata, deadline, currentTime, checkedRevocation)
	pathBuilder := pki.NewCertPathBuilder(target, trustStore.trustStore(), pathBuilderDelegate, derVerificationTime,
		pki.ServerAuth, false, userInitialPolicySet, false, false)
	pathBuilder.AddCertIssuerSource(intermediates)
	// Naive has no QWAC issuer source and disables network fetches (AIA).
	pathBuilder.SetIterationLimit(pathBuilderIterationLimit)
	return pathBuilder.Run()
}

func assignVerifyResult(inputCert *X509Certificate, bestPathPossiblyInvalid *pki.CertPathBuilderResultPath,
	typ verificationType, checkedRevocationForSomePath bool, trustStore *certVerifyProcTrustStore, verifyResult *CertVerifyResult) base.NetError {
	if bestPathPossiblyInvalid == nil {
		verifyResult.CertStatus |= CERT_STATUS_AUTHORITY_INVALID
		return base.ERR_CERT_AUTHORITY_INVALID
	}
	partialPath := bestPathPossiblyInvalid
	appendPublicKeyHashes(partialPath, &verifyResult.PublicKeyHashes)
	pathIsValid := partialPath.IsValid()
	trustedCert := partialPath.GetTrustedCert()
	if trustedCert != nil {
		if anchor := partialPath.TrustAnchor.MTC; anchor != nil {
			verifyResult.IsIssuedByKnownRoot = trustStore.isKnownMTCAnchor(anchor)
		} else {
			verifyResult.IsIssuedByKnownRoot = trustStore.isKnownRoot(trustedCert)
		}
		if trustStore.chromeRootStoreVersion() != 0 {
			if id := trustStore.getCRSRootIDForCert(partialPath); id != 0 {
				verifyResult.CRSRootID = id
			} else if verifyResult.IsIssuedByKnownRoot {
				verifyResult.CRSRootID = CRSRootIDUnknownID
			} else {
				verifyResult.CRSRootID = CRSRootIDPrivatelyTrustedRoot
			}
		}
	}
	if pathIsValid && typ == verificationEV {
		verifyResult.CertStatus |= CERT_STATUS_IS_EV
	}
	if checkedRevocationForSomePath {
		verifyResult.CertStatus |= CERT_STATUS_REV_CHECKING_ENABLED
	}
	verifyResult.VerifiedCert = createVerifiedCertChain(inputCert, partialPath)
	mapPathBuilderErrorsToCertStatus(&partialPath.Errors, &verifyResult.CertStatus)
	chromium.Check(pathIsValid || IsCertStatusError(verifyResult.CertStatus), "invalid certificate path without an error status")
	if data := getPathBuilderDelegateData(partialPath); data != nil {
		verifyResult.OCSPResult = data.stapledOCSPVerifyResult
		verifyResult.SCTs = data.scts
		verifyResult.PolicyCompliance = data.ctPolicyCompliance
		verifyResult.CTRequirementStatus = data.ctRequirementStatus
	}
	if IsCertStatusError(verifyResult.CertStatus) {
		// kSelfSignedLocalNetworkInterstitial is disabled in this build.
		return MapCertStatusToNetError(verifyResult.CertStatus)
	}
	return base.OK
}

// Only the immutable verification state reaches the worker. The worker
// can outlive the request when its caller cancels.
type certVerifyProcBuiltin struct {
	systemTrustStore     *systemTrustStore
	additionalTrustStore pki.TrustStoreInMemory
}

func (v *certVerifyProcBuiltin) verifyInternal(ctx context.Context, inputCert *X509Certificate, hostname string, ocspResponse, sctList []byte, flags uint32,
	now func() time.Time, verifyResult *CertVerifyResult) base.NetError {
	deadline := chromium.TimeTicksNow().Add(maxVerificationTime)
	var derVerificationSystemTime der.GeneralizedTime
	if !der.EncodePosixTimeAsGeneralizedTime(now().Unix(), &derVerificationSystemTime) {
		verifyResult.CertStatus |= CERT_STATUS_AUTHORITY_INVALID
		return base.ERR_CERT_AUTHORITY_INVALID
	}

	var parsingErrors pki.CertErrors
	target := parseCertificateFromBuffer(inputCert.CertBuffers[0], &parsingErrors)
	if target == nil {
		verifyResult.CertStatus |= CERT_STATUS_INVALID
		return base.ERR_CERT_INVALID
	}
	var intermediates pki.CertIssuerSourceStatic
	addIntermediatesToIssuerSource(inputCert, &intermediates)
	trustStore := newCertVerifyProcTrustStore(v.systemTrustStore, &v.additionalTrustStore)
	evMetadata := getEVRootCAMetadata()
	checkedRevocationForSomePath := false

	// No network time tracker is installed. The path builder shares the
	// DER verification time across attempts, but each delegate uses a fresh
	// wall clock sample for OCSP and certificate transparency.
	attempts := make([]verificationType, 0, 2)
	if isEVCandidate(evMetadata, target) {
		attempts = append(attempts, verificationEV)
	}
	attempts = append(attempts, verificationDV)

	var result pki.CertPathBuilderResult
	curAttempt := verificationDV
	for curAttemptIndex := 0; curAttemptIndex < len(attempts); curAttemptIndex++ {
		curAttempt = attempts[curAttemptIndex]
		if minimum := chromium.TimeTicksNow().Add(perAttemptMinVerificationTimeLimit); minimum.After(deadline) {
			deadline = minimum
		}
		result = tryBuildPath(ctx, target, &intermediates, hostname, trustStore, derVerificationSystemTime,
			now(), deadline, curAttempt, flags, ocspResponse, sctList, evMetadata, &checkedRevocationForSomePath)
		if result.HasValidPath() {
			break
		}
		if result.ExceededDeadline {
			break
		}
	}

	bestPathPossiblyInvalid := result.GetBestPathPossiblyInvalid()
	return assignVerifyResult(inputCert, bestPathPossiblyInvalid, curAttempt, checkedRevocationForSomePath, trustStore, verifyResult)
}
