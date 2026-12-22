// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/cert_verify_result.cc in NaiveProxy v154.0.8037.49-5.

package cert

import "github.com/metacubex/naiveproxy-go/internal/boringssl/pki"

const (
	CRSRootIDPrivatelyTrustedRoot int32 = 1
	CRSRootIDUnknownID            int32 = 2
)

type CertVerifyResult struct {
	VerifiedCert        *X509Certificate
	CertStatus          CertStatus
	PublicKeyHashes     [][32]byte
	IsIssuedByKnownRoot bool
	OCSPResult          pki.OCSPVerifyResult
	SCTs                []SignedCertificateTimestampAndStatus
	PolicyCompliance    CTPolicyCompliance
	CTRequirementStatus ctRequirementsStatus
	CRSRootID           int32 // Zero is reserved and denotes an absent ID.
}

// NewCertVerifyResult starts with unknown OCSP revocation status and
// unavailable CT policy details, as in CertVerifyResult::Reset.
func NewCertVerifyResult() CertVerifyResult {
	var r CertVerifyResult
	r.reset()
	return r
}

// DER buffers and the parsed fields are immutable. Give each consumer its own
// containers for the verified chain and hashes.
func (r CertVerifyResult) clone() CertVerifyResult {
	if r.VerifiedCert != nil {
		cert := *r.VerifiedCert
		cert.CertBuffers = append(cert.CertBuffers[:0:0], cert.CertBuffers...)
		r.VerifiedCert = &cert
	}
	r.PublicKeyHashes = append(r.PublicKeyHashes[:0:0], r.PublicKeyHashes...)
	r.SCTs = append(r.SCTs[:0:0], r.SCTs...)
	return r
}

// CertVerifyResult::Reset in net/cert/cert_verify_result.cc leaves the
// optional crs_root_id untouched. It starts out absent on construction.
func (r *CertVerifyResult) reset() {
	r.VerifiedCert = nil
	r.CertStatus = 0
	r.IsIssuedByKnownRoot = false

	r.PublicKeyHashes = nil
	r.OCSPResult = pki.OCSPVerifyResult{RevocationStatus: pki.OCSPUnknown}

	r.SCTs = nil
	r.PolicyCompliance = CTPolicyComplianceDetailsNotAvailable
	r.CTRequirementStatus = ctNotRequired
}
