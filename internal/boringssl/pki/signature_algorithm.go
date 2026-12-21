// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/signature_algorithm.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

type DigestAlgorithm int

const (
	Md2 DigestAlgorithm = iota
	Md4
	Md5
	Sha1
	Sha256
	Sha384
	Sha512
)

type SignatureAlgorithm int

const (
	RsaPkcs1Sha1 SignatureAlgorithm = iota
	RsaPkcs1Sha256
	RsaPkcs1Sha384
	RsaPkcs1Sha512
	EcdsaSha1
	EcdsaSha256
	EcdsaSha384
	EcdsaSha512
	RsaPssSha256
	RsaPssSha384
	RsaPssSha512
	MtcProofDraftPlants04
	Mldsa44
	Mldsa65
	Mldsa87
)

func isNull(input der.Input) bool {
	parser := der.NewParser(input)
	var nullValue der.Input
	if !parser.ReadTag(bs.Null, &nullValue) {
		return false
	}
	if !nullValue.Empty() {
		return false
	}
	return !parser.HasMore()
}

func isNullOrEmpty(input der.Input) bool { return isNull(input) || input.Empty() }

func parseMaskGenAlgorithm(input der.Input, mgf1Hash *DigestAlgorithm) bool {
	var oid, params der.Input
	if !ParseAlgorithmIdentifier(input, &oid, &params) {
		return false
	}
	if !oid.Equal(der.Input(kOidMgf1)) {
		return false
	}
	return ParseHashAlgorithm(params, mgf1Hash)
}

func parseRsaPss(params der.Input) (SignatureAlgorithm, bool) {
	parser := der.NewParser(params)
	var paramsParser der.Parser
	if !parser.ReadSequence(&paramsParser) {
		return 0, false
	}
	if parser.HasMore() {
		return 0, false
	}

	var field der.Input
	var hash, mgf1Hash DigestAlgorithm
	var saltLengthParser der.Parser
	var saltLength uint64
	if !paramsParser.ReadTag(bs.ContextSpecific|bs.Constructed|0, &field) ||
		!ParseHashAlgorithm(field, &hash) ||
		!paramsParser.ReadTag(bs.ContextSpecific|bs.Constructed|1, &field) ||
		!parseMaskGenAlgorithm(field, &mgf1Hash) ||
		!paramsParser.ReadConstructed(bs.ContextSpecific|bs.Constructed|2, &saltLengthParser) ||
		!saltLengthParser.ReadUint64(&saltLength) ||
		saltLengthParser.HasMore() || paramsParser.HasMore() {
		return 0, false
	}
	if hash != mgf1Hash {
		return 0, false
	}
	if hash == Sha256 && saltLength == 32 {
		return RsaPssSha256, true
	}
	if hash == Sha384 && saltLength == 48 {
		return RsaPssSha384, true
	}
	if hash == Sha512 && saltLength == 64 {
		return RsaPssSha512, true
	}
	return 0, false
}

func ParseAlgorithmIdentifier(input der.Input, algorithm, parameters *der.Input) bool {
	parser := der.NewParser(input)
	var algorithmIdentifierParser der.Parser
	if !parser.ReadSequence(&algorithmIdentifierParser) {
		return false
	}
	if parser.HasMore() {
		return false
	}
	if !algorithmIdentifierParser.ReadTag(bs.Object, algorithm) {
		return false
	}
	*parameters = nil
	if algorithmIdentifierParser.HasMore() && !algorithmIdentifierParser.ReadRawTLV(parameters) {
		return false
	}
	return !algorithmIdentifierParser.HasMore()
}

func ParseHashAlgorithm(input der.Input, out *DigestAlgorithm) bool {
	var cbs bs.CBS
	cbs.Init(input)
	md := digest.ParseDigestAlgorithm(&cbs)
	if md == digest.SHA1() {
		*out = Sha1
	} else if md == digest.SHA256() {
		*out = Sha256
	} else if md == digest.SHA384() {
		*out = Sha384
	} else if md == digest.SHA512() {
		*out = Sha512
	} else {
		return false
	}
	return true
}

func ParseSignatureAlgorithm(algorithmIdentifier der.Input) (SignatureAlgorithm, bool) {
	var oid, params der.Input
	if !ParseAlgorithmIdentifier(algorithmIdentifier, &oid, &params) {
		return 0, false
	}

	if oid.Equal(der.Input(kOidSha1WithRsaEncryption)) && isNullOrEmpty(params) {
		return RsaPkcs1Sha1, true
	}
	if oid.Equal(der.Input(kOidSha256WithRsaEncryption)) && isNullOrEmpty(params) {
		return RsaPkcs1Sha256, true
	}
	if oid.Equal(der.Input(kOidSha384WithRsaEncryption)) && isNullOrEmpty(params) {
		return RsaPkcs1Sha384, true
	}
	if oid.Equal(der.Input(kOidSha512WithRsaEncryption)) && isNullOrEmpty(params) {
		return RsaPkcs1Sha512, true
	}
	if oid.Equal(der.Input(kOidSha1WithRsaSignature)) && isNullOrEmpty(params) {
		return RsaPkcs1Sha1, true
	}
	if oid.Equal(der.Input(kOidEcdsaWithSha1)) && params.Empty() {
		return EcdsaSha1, true
	}
	if oid.Equal(der.Input(kOidEcdsaWithSha256)) && params.Empty() {
		return EcdsaSha256, true
	}
	if oid.Equal(der.Input(kOidEcdsaWithSha384)) && params.Empty() {
		return EcdsaSha384, true
	}
	if oid.Equal(der.Input(kOidEcdsaWithSha512)) && params.Empty() {
		return EcdsaSha512, true
	}
	if oid.Equal(der.Input(kOidAlgMldsa44)) && params.Empty() {
		return Mldsa44, true
	}
	if oid.Equal(der.Input(kOidAlgMldsa65)) && params.Empty() {
		return Mldsa65, true
	}
	if oid.Equal(der.Input(kOidAlgMldsa87)) && params.Empty() {
		return Mldsa87, true
	}
	if oid.Equal(der.Input(kOidRsaSsaPss)) {
		return parseRsaPss(params)
	}
	if oid.Equal(der.Input(kOidAlgMtcProofDraftPlants04)) && params.Empty() {
		return MtcProofDraftPlants04, true
	}
	return 0, false
}

func GetTlsServerEndpointDigestAlgorithm(alg SignatureAlgorithm) (DigestAlgorithm, bool) {
	switch alg {
	case RsaPkcs1Sha1, EcdsaSha1:
		return Sha256, true
	case RsaPkcs1Sha256, EcdsaSha256:
		return Sha256, true
	case RsaPkcs1Sha384, EcdsaSha384:
		return Sha384, true
	case RsaPkcs1Sha512, EcdsaSha512:
		return Sha512, true
	case RsaPssSha256:
		return Sha256, true
	case RsaPssSha384:
		return Sha384, true
	case RsaPssSha512:
		return Sha512, true
	case MtcProofDraftPlants04, Mldsa44, Mldsa65, Mldsa87:
		return 0, false
	}
	return 0, false
}
