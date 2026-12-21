// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/verify_signed_data.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"runtime"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/rsa"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

func ParsePublicKey(spki der.Input, out **evp.PKey) bool {
	algs := []*evp.PKeyAlgorithm{
		evp.RSA, evp.ECP256, evp.ECP384, evp.ECP521,
		evp.MLDSA44, evp.MLDSA65, evp.MLDSA87,
	}
	*out = evp.PKeyFromSubjectPublicKeyInfo(spki, algs)
	return *out != nil
}

type CacheValue int

const (
	CacheValid CacheValue = iota
	CacheInvalid
	CacheUnknown
)

// SignatureVerifyCache corresponds to include/openssl/pki/signature_verify_cache.h.
type SignatureVerifyCache interface {
	Store(key string, value CacheValue)
	Check(key string) CacheValue
}

// The C++ cache hashes integers in native memory order.
func cacheByteOrder() binary.ByteOrder {
	switch runtime.GOARCH {
	case "mips", "mips64", "ppc64", "s390x", "sparc64":
		return binary.BigEndian
	default:
		return binary.LittleEndian
	}
}

func sha256UpdateWithLengthPrefixedData(h hash.Hash, data []byte) bool {
	var length [8]byte
	cacheByteOrder().PutUint64(length[:], uint64(len(data)))
	if _, err := h.Write(length[:]); err != nil {
		return false
	}
	_, err := h.Write(data)
	return err == nil
}

const verifyCacheKeyVersion = 1

func signatureVerifyCacheKey(algorithmName string, signedData, signatureValueBytes der.Input, publicKey *evp.PKey) string {
	var publicKeyCBB bs.CBB
	defer publicKeyCBB.Cleanup()
	var cacheDigest [sha256.Size]byte
	var version [4]byte
	cacheByteOrder().PutUint32(version[:], verifyCacheKeyVersion)
	if !publicKeyCBB.Init(128) || !evp.MarshalPublicKey(&publicKeyCBB, publicKey) {
		return ""
	}

	sCtx := sha256.New()
	if _, err := sCtx.Write(version[:]); err != nil {
		return ""
	}
	if !sha256UpdateWithLengthPrefixedData(sCtx, []byte(algorithmName)) ||
		!sha256UpdateWithLengthPrefixedData(sCtx, publicKeyCBB.Data()) ||
		!sha256UpdateWithLengthPrefixedData(sCtx, signatureValueBytes) ||
		!sha256UpdateWithLengthPrefixedData(sCtx, signedData) {
		return ""
	}
	return string(sCtx.Sum(cacheDigest[:0]))
}

func VerifySignedData(algorithm SignatureAlgorithm, signedData der.Input, signatureValue der.BitString,
	publicKey *evp.PKey, cache SignatureVerifyCache) bool {
	expectedPKeyID := evp.KeyID(1)
	var md *digest.MD
	var isRSAPSS bool
	var cacheAlgorithmName string
	switch algorithm {
	case RsaPkcs1Sha1:
		expectedPKeyID = evp.KeyRSA
		md = digest.SHA1()
		cacheAlgorithmName = "RsaPkcs1Sha1"
	case RsaPkcs1Sha256:
		expectedPKeyID = evp.KeyRSA
		md = digest.SHA256()
		cacheAlgorithmName = "RsaPkcs1Sha256"
	case RsaPkcs1Sha384:
		expectedPKeyID = evp.KeyRSA
		md = digest.SHA384()
		cacheAlgorithmName = "RsaPkcs1Sha384"
	case RsaPkcs1Sha512:
		expectedPKeyID = evp.KeyRSA
		md = digest.SHA512()
		cacheAlgorithmName = "RsaPkcs1Sha512"
	case EcdsaSha1:
		expectedPKeyID = evp.KeyEC
		md = digest.SHA1()
		cacheAlgorithmName = "EcdsaSha1"
	case EcdsaSha256:
		expectedPKeyID = evp.KeyEC
		md = digest.SHA256()
		cacheAlgorithmName = "EcdsaSha256"
	case EcdsaSha384:
		expectedPKeyID = evp.KeyEC
		md = digest.SHA384()
		cacheAlgorithmName = "EcdsaSha384"
	case EcdsaSha512:
		expectedPKeyID = evp.KeyEC
		md = digest.SHA512()
		cacheAlgorithmName = "EcdsaSha512"
	case RsaPssSha256:
		expectedPKeyID = evp.KeyRSA
		md = digest.SHA256()
		cacheAlgorithmName = "RsaPssSha256"
		isRSAPSS = true
	case RsaPssSha384:
		expectedPKeyID = evp.KeyRSA
		md = digest.SHA384()
		cacheAlgorithmName = "RsaPssSha384"
		isRSAPSS = true
	case RsaPssSha512:
		expectedPKeyID = evp.KeyRSA
		md = digest.SHA512()
		cacheAlgorithmName = "RsaPssSha512"
		isRSAPSS = true
	case MtcProofDraftPlants04:
		return false
	case Mldsa44:
		expectedPKeyID = evp.KeyMLDSA44
		cacheAlgorithmName = "Mldsa44"
	case Mldsa65:
		expectedPKeyID = evp.KeyMLDSA65
		cacheAlgorithmName = "Mldsa65"
	case Mldsa87:
		expectedPKeyID = evp.KeyMLDSA87
		cacheAlgorithmName = "Mldsa87"
	default:
		return false
	}
	if expectedPKeyID != publicKey.ID() {
		return false
	}
	if signatureValue.UnusedBits() != 0 {
		return false
	}
	signatureValueBytes := signatureValue.Bytes()
	var cacheKey string
	if cache != nil {
		cacheKey = signatureVerifyCacheKey(cacheAlgorithmName, signedData, signatureValueBytes, publicKey)
		if cacheKey != "" {
			switch cache.Check(cacheKey) {
			case CacheValid:
				return true
			case CacheInvalid:
				return false
			case CacheUnknown:
			}
		}
	}
	var ctx evp.MDContext
	var pctx *evp.PKeyContext
	if !ctx.DigestVerifyInit(&pctx, md, publicKey) {
		return false
	}
	if isRSAPSS {
		if !pctx.SetRSAPadding(rsa.PKCS1PSSPadding) ||
			!pctx.SetRSAPSSSaltLen(rsa.PSSSaltLenDigest) {
			return false
		}
	}
	ret := ctx.DigestVerify(signatureValueBytes, signedData)
	if cacheKey != "" {
		value := CacheInvalid
		if ret {
			value = CacheValid
		}
		cache.Store(cacheKey, value)
	}
	return ret
}

func VerifySignedDataWithSPKI(algorithm SignatureAlgorithm, signedData der.Input, signatureValue der.BitString,
	spki der.Input, cache SignatureVerifyCache) bool {
	var publicKey *evp.PKey
	if !ParsePublicKey(spki, &publicKey) {
		return false
	}
	return VerifySignedData(algorithm, signedData, signatureValue, publicKey, cache)
}
