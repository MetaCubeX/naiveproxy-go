// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/evp/evp_asn1.cc at ac39ea6853833c1f18fd23614091d11855e71752.

// Package evp dispatches public key parsing and signature verification by
// algorithm.
package evp

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/fipsmodule/mldsa"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/rsa"
)

type KeyID int

const (
	KeyRSA     KeyID = 6
	KeyEC      KeyID = 408
	KeyEd25519 KeyID = 949
	KeyMLDSA44 KeyID = 967
	KeyMLDSA65 KeyID = 968
	KeyMLDSA87 KeyID = 969
)

type decodeResult int

const (
	decodeError decodeResult = iota
	decodeOK
	decodeUnsupported
)

// The SPKI decoder selects an ASN.1 method and, for EC, a named group.
// A verification context takes its operation method from the decoded key.
type PKeyAlgorithm struct {
	method *pkeyASN1Method
	group  *ec.Group
}

type pkeyASN1Method struct {
	id         KeyID
	oid        string
	pkeyMethod *pkeyMethod
	pubDecode  func(*PKeyAlgorithm, *PKey, *bs.CBS, *bs.CBS) decodeResult
	pubEncode  func(*bs.CBB, *PKey) bool
	pkeySize   func(*PKey) int
	pkeyBits   func(*PKey) int
	mlDSA      mlDSATraits
}

// pkeyData represents the single type-specific pointer in EvpPkey.
// set0 replaces the entire value when installing a key.
type pkeyData struct {
	RSA     *rsa.PublicKey
	EC      *ec.PublicKey
	Ed25519 *[32]byte
	MLDSA   *mldsa.PublicKey
}

type PKey struct {
	pkeyData
	ameth *pkeyASN1Method
}

func PKeyFromSubjectPublicKeyInfo(in []byte, algs []*PKeyAlgorithm) *PKey {
	var cbs, spki, algorithm, oid, key bs.CBS
	cbs.Init(in)
	if !cbs.GetASN1(&spki, bs.Sequence) ||
		!spki.GetASN1(&algorithm, bs.Sequence) ||
		!algorithm.GetASN1(&oid, bs.Object) ||
		!spki.GetASN1(&key, bs.BitString) ||
		spki.Len() != 0 || cbs.Len() != 0 {
		return nil
	}
	ret := new(PKey)
	for _, alg := range algs {
		if alg.method == nil || alg.method.pubDecode == nil || alg.method.oid != string(oid.Data()) {
			continue
		}
		keyBytes := key
		var padding uint8
		if !keyBytes.GetU8(&padding) || padding != 0 {
			return nil
		}
		params := algorithm
		switch alg.method.pubDecode(alg, ret, &params, &keyBytes) {
		case decodeError:
			return nil
		case decodeOK:
			return ret
		case decodeUnsupported:
			continue
		}
	}
	return nil
}

func MarshalPublicKey(b *bs.CBB, key *PKey) bool {
	if key.ameth == nil || key.ameth.pubEncode == nil {
		return false
	}
	if key.pkeyData == (pkeyData{}) {
		return false
	}
	return key.ameth.pubEncode(b, key)
}

// GetDefaultEVPAlgorithms in crypto/evp/internal.h, restricted to the SPKI
// algorithms in the TLS peer and PKI paths. The PKI signature verifier passes
// its own narrower list to PKeyFromSubjectPublicKeyInfo.
func getDefaultEVPAlgorithms() []*PKeyAlgorithm {
	return []*PKeyAlgorithm{ECP256, ECP384, ECP521, Ed25519, RSA, MLDSA44, MLDSA65, MLDSA87}
}

func ParsePublicKey(in *bs.CBS) *PKey {
	var elem bs.CBS
	if !in.GetASN1Element(&elem, bs.Sequence) {
		return nil
	}
	algs := getDefaultEVPAlgorithms()
	return PKeyFromSubjectPublicKeyInfo(elem.Data(), algs)
}
