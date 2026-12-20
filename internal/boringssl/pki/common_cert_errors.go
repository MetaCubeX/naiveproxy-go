// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/common_cert_errors.h in NaiveProxy v154.0.8037.49-5.

package pki

// Export the IDs referenced by Chromium's certificate verifier.
const (
	ErrCertificateRevoked        = kCertificateRevoked
	ErrNoRevocationMechanism     = kNoRevocationMechanism
	ErrUnableToCheckRevocation   = kUnableToCheckRevocation
	ErrUnacceptablePublicKey     = kUnacceptablePublicKey
	ErrValidityFailedNotAfter    = kValidityFailedNotAfter
	ErrValidityFailedNotBefore   = kValidityFailedNotBefore
	ErrDistrustedByTrustStore    = kDistrustedByTrustStore
	ErrVerifySignedDataFailed    = kVerifySignedDataFailed
	ErrNoIssuersFound            = kNoIssuersFound
	ErrSubjectDoesNotMatchIssuer = kSubjectDoesNotMatchIssuer
	ErrDeadlineExceeded          = kDeadlineExceeded
	ErrIterationLimitExceeded    = kIterationLimitExceeded
)
