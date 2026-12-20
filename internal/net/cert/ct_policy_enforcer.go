// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/{do_nothing_ct_verifier,ct_policy_enforcer,
// require_ct_delegate}.cc in NaiveProxy v154.0.8037.49-5.

package cert

import "time"

type ctPolicyCompliance int

const (
	ctPolicyCompliesViaSCTs ctPolicyCompliance = iota
	ctPolicyNotEnoughSCTs
	ctPolicyNotDiverseSCTs
	ctPolicyBuildNotTimely
	ctPolicyComplianceDetailsNotAvailable
)

type ctRequirementsStatus int

const (
	ctNotRequired ctRequirementsStatus = iota
	ctRequirementsMet
	ctRequirementsNotMetStatus
	ctRequirementOverridden
	ctRequirementOverriddenAppliesAcrossNames
)

const sctStatusOK uint32 = 3

type signedCertificateTimestamp struct {
	logID     string
	timestamp time.Time
}

type signedCertificateTimestampAndStatus struct {
	sct    *signedCertificateTimestamp
	status uint32
}

// CertVerifier's default factory pairs DoNothingCTVerifier with
// DefaultCTPolicyEnforcer. There is no log list or RequireCTDelegate.
type doNothingCTVerifier struct{}

func (_ doNothingCTVerifier) verify(_ *X509Certificate, _, _ []byte, _ time.Time, outputSCTs *[]signedCertificateTimestampAndStatus) {
	*outputSCTs = nil
}

type defaultCTPolicyEnforcer struct{}

func (_ defaultCTPolicyEnforcer) checkCompliance(_ *X509Certificate, _ []*signedCertificateTimestamp, _ time.Time) ctPolicyCompliance {
	return ctPolicyBuildNotTimely
}

func (_ defaultCTPolicyEnforcer) getLogDisqualificationTime(string) *time.Time { return nil }
func (_ defaultCTPolicyEnforcer) isCTEnabled() bool                            { return false }
func (_ defaultCTPolicyEnforcer) isLogDataTimely(time.Time) bool               { return false }

func checkCTRequirements(_ string, isIssuedByKnownRoot bool, _ [][32]byte, _ *X509Certificate, policyCompliance ctPolicyCompliance) ctRequirementsStatus {
	if !isIssuedByKnownRoot {
		return ctNotRequired
	}
	if policyCompliance == ctPolicyCompliesViaSCTs || policyCompliance == ctPolicyBuildNotTimely {
		return ctRequirementsMet
	}
	return ctRequirementsNotMetStatus
}
