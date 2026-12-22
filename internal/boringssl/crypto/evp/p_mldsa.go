// Copyright 2025 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/evp/p_mldsa.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package evp

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/fipsmodule/mldsa"
)

type mlDSATraits struct {
	publicKeyBytes, signatureBytes int
	parsePublicKey                 func(*mldsa.PublicKey, *bs.CBS) bool
	verify                         func(*mldsa.PublicKey, []byte, []byte, []byte) bool
}

var (
	MLDSA44 = &PKeyAlgorithm{method: &pkeyASN1Method{
		id: KeyMLDSA44, oid: "\x60\x86\x48\x01\x65\x03\x04\x03\x11",
		pubDecode: mlDSADecodePublic, pubEncode: mlDSAEncodePublic,
		pkeyMethod: &pkeyMethod{pkeyID: KeyMLDSA44, verifyMessage: (*PKeyContext).mlDSAVerifyMessage},
		pkeySize:   mlDSAPkeySize, pkeyBits: mlDSAPkeyBits,
		mlDSA: mlDSATraits{
			mldsa.PublicKeyBytes44, mldsa.SignatureBytes44,
			mldsa.MLDSA44.ParsePublicKey, mldsa.MLDSA44.Verify,
		},
	}}
	MLDSA65 = &PKeyAlgorithm{method: &pkeyASN1Method{
		id: KeyMLDSA65, oid: "\x60\x86\x48\x01\x65\x03\x04\x03\x12",
		pubDecode: mlDSADecodePublic, pubEncode: mlDSAEncodePublic,
		pkeyMethod: &pkeyMethod{pkeyID: KeyMLDSA65, verifyMessage: (*PKeyContext).mlDSAVerifyMessage},
		pkeySize:   mlDSAPkeySize, pkeyBits: mlDSAPkeyBits,
		mlDSA: mlDSATraits{
			mldsa.PublicKeyBytes65, mldsa.SignatureBytes65,
			mldsa.MLDSA65.ParsePublicKey, mldsa.MLDSA65.Verify,
		},
	}}
	MLDSA87 = &PKeyAlgorithm{method: &pkeyASN1Method{
		id: KeyMLDSA87, oid: "\x60\x86\x48\x01\x65\x03\x04\x03\x13",
		pubDecode: mlDSADecodePublic, pubEncode: mlDSAEncodePublic,
		pkeyMethod: &pkeyMethod{pkeyID: KeyMLDSA87, verifyMessage: (*PKeyContext).mlDSAVerifyMessage},
		pkeySize:   mlDSAPkeySize, pkeyBits: mlDSAPkeyBits,
		mlDSA: mlDSATraits{
			mldsa.PublicKeyBytes87, mldsa.SignatureBytes87,
			mldsa.MLDSA87.ParsePublicKey, mldsa.MLDSA87.Verify,
		},
	}}
)

func mlDSASetRawPublic(alg *PKeyAlgorithm, out *PKey, in []byte) bool {
	pub := new(mldsa.PublicKey)
	var c bs.CBS
	c.Init(in)
	if !alg.method.mlDSA.parsePublicKey(pub, &c) || c.Len() != 0 {
		return false
	}
	out.set0(alg.method, pkeyData{MLDSA: pub})
	return true
}

func mlDSADecodePublic(alg *PKeyAlgorithm, out *PKey, params, key *bs.CBS) decodeResult {
	if params.Len() != 0 {
		return decodeError
	}
	if mlDSASetRawPublic(alg, out, key.Data()) {
		return decodeOK
	}
	return decodeError
}

func mlDSAEncodePublic(out *bs.CBB, key *PKey) bool {
	var spki, algorithm, keyBitstring bs.CBB
	if !out.AddASN1(&spki, bs.Sequence) ||
		!spki.AddASN1(&algorithm, bs.Sequence) ||
		!algorithm.AddASN1Element(bs.Object, []byte(key.ameth.oid)) ||
		!spki.AddASN1(&keyBitstring, bs.BitString) ||
		!keyBitstring.AddU8(0) ||
		!mldsa.MarshalPublicKey(&keyBitstring, key.MLDSA) ||
		!out.Flush() {
		return false
	}
	return true
}

func mlDSAPkeySize(key *PKey) int { return key.ameth.mlDSA.signatureBytes }
func mlDSAPkeyBits(key *PKey) int { return key.ameth.mlDSA.publicKeyBytes * 8 }

func (p *PKeyContext) mlDSAVerifyMessage(sig, tbs []byte) bool {
	return p.pkey.ameth.mlDSA.verify(p.pkey.MLDSA, sig, tbs, nil)
}
