// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/evp/evp_asn1.cc at ac39ea6853833c1f18fd23614091d11855e71752.

// Package evp dispatches public key parsing and signature verification by
// algorithm.
package evp

import bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"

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

func ParsePublicKey(in *bs.CBS) *PKey {
	var elem bs.CBS
	if !in.GetASN1Element(&elem, bs.Sequence) {
		return nil
	}
	algs := getDefaultEVPAlgorithms()
	return PKeyFromSubjectPublicKeyInfo(elem.Data(), algs)
}
