// Copyright 2017 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/simple_path_builder_delegate.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
)

const (
	kRsaModulusTooSmall        CertErrorID = "RSA modulus too small"
	kUnacceptableCurveForEcdsa CertErrorID = "Only P-256, P-384, P-521 are supported for ECDSA"
)

type DigestPolicy int

const (
	Strong DigestPolicy = iota
	WeakAllowSha1
)

// SimplePathBuilderDelegate holds the algorithm policy from the upstream
// delegate.
type SimplePathBuilderDelegate struct {
	MinRSAModulusLengthBits uint64
	DigestPolicy            DigestPolicy
}

func isAcceptableCurveForEcdsa(group *ec.Group) bool {
	switch group {
	case &ec.P256, &ec.P384, &ec.P521:
		return true
	}
	return false
}

func (d *SimplePathBuilderDelegate) IsSignatureAlgorithmAcceptable(algorithm SignatureAlgorithm, errors *CertErrors) bool {
	switch algorithm {
	case RsaPkcs1Sha1, EcdsaSha1:
		return d.DigestPolicy == WeakAllowSha1
	case RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512,
		EcdsaSha256, EcdsaSha384, EcdsaSha512,
		RsaPssSha256, RsaPssSha384, RsaPssSha512,
		MtcProofDraftPlants04, Mldsa44, Mldsa65, Mldsa87:
		return true
	}
	return false
}

func (d *SimplePathBuilderDelegate) IsPublicKeyAcceptable(key *evp.PKey, errors *CertErrors) bool {
	pkeyID := key.ID()
	if pkeyID == evp.KeyRSA {
		bits := uint64(key.Bits())
		if bits < d.MinRSAModulusLengthBits {
			errors.AddWarning(kRsaModulusTooSmall, CreateCertErrorParams2SizeT("actual", bits, "minimum", d.MinRSAModulusLengthBits))
			return false
		}
		return true
	}
	if pkeyID == evp.KeyEC {
		if !isAcceptableCurveForEcdsa(key.GetECCurveNID()) {
			errors.AddWarning(kUnacceptableCurveForEcdsa)
			return false
		}
		return true
	}
	if pkeyID == evp.KeyMLDSA44 || pkeyID == evp.KeyMLDSA65 || pkeyID == evp.KeyMLDSA87 {
		return true
	}
	return false
}

func (d *SimplePathBuilderDelegate) IsDeadlineExpired() bool               { return false }
func (d *SimplePathBuilderDelegate) IsDebugLogEnabled() bool               { return false }
func (d *SimplePathBuilderDelegate) AcceptPreCertificates() bool           { return false }
func (d *SimplePathBuilderDelegate) GetMTCCosigner(id []byte) *MTCCosigner { return nil }

func (d *SimplePathBuilderDelegate) IsCosignatureVerificationResultAcceptable(anchor *MTCAnchor, validAdditionalCosigners [][]byte) bool {
	return true
}

func (d *SimplePathBuilderDelegate) DebugLog(msg string)                  {}
func (d *SimplePathBuilderDelegate) GetVerifyCache() SignatureVerifyCache { return nil }

func (d *SimplePathBuilderDelegate) CheckPathAfterVerification(builder *CertPathBuilder, path *CertPathBuilderResultPath) {
}
