// Copyright 2006-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/evp/p_ec.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package evp

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ecdsa"
)

const oidECPublicKey = "\x2a\x86\x48\xce\x3d\x02\x01"

var (
	ecMethod     = &pkeyMethod{pkeyID: KeyEC, verify: (*PKeyContext).pkeyECVerify, ctrl: (*PKeyContext).pkeyECCtrl}
	ecASN1Method = &pkeyASN1Method{
		id: KeyEC, oid: oidECPublicKey, pkeyMethod: ecMethod,
		pubDecode: ecKeyPubDecode, pubEncode: ecKeyPubEncode,
		pkeySize: intECSize, pkeyBits: ecBits,
	}
	ECP256 = &PKeyAlgorithm{method: ecASN1Method, group: &ec.P256}
	ECP384 = &PKeyAlgorithm{method: ecASN1Method, group: &ec.P384}
	ECP521 = &PKeyAlgorithm{method: ecASN1Method, group: &ec.P521}
)

func ecKeyPubEncode(out *bs.CBB, key *PKey) bool {
	var spki, algorithm, keyBitstring bs.CBB
	if !out.AddASN1(&spki, bs.Sequence) ||
		!spki.AddASN1(&algorithm, bs.Sequence) ||
		!algorithm.AddASN1Element(bs.Object, []byte(key.ameth.oid)) ||
		!ec.MarshalCurveName(&algorithm, key.EC.Group) ||
		!spki.AddASN1(&keyBitstring, bs.BitString) ||
		!keyBitstring.AddU8(0) ||
		!ec.PointToCBB(&keyBitstring, key.EC, ec.PointConversionUncompressed) ||
		!out.Flush() {
		return false
	}
	return true
}

func ecKeyPubDecode(alg *PKeyAlgorithm, out *PKey, params, key *bs.CBS) decodeResult {
	if alg.group == nil {
		return decodeUnsupported
	}
	group, unknown := ec.ParseCurveName(params, []*ec.Group{alg.group})
	if group == nil {
		if unknown {
			return decodeUnsupported
		}
		return decodeError
	}
	if params.Len() != 0 {
		return decodeError
	}
	// EC_KEY_oct2key sets the public point without changing the default
	// EC_KEY conversion form, even for a compressed input point.
	pub := &ec.PublicKey{Group: group, ConvForm: ec.PointConversionUncompressed}
	if !ec.OctToKey(pub, key.Data()) {
		return decodeError
	}
	out.assignECKey(alg.method, pub)
	return decodeOK
}

func intECSize(key *PKey) int { return ecdsa.Size(key.EC) }

func ecBits(key *PKey) int {
	group := key.EC.Group
	if group == nil {
		return 0
	}
	return group.Curve.Params().N.BitLen()
}

// The verifier constructs its context from a key. pkey_ec_init receives
// no key generation algorithm, so EC_PKEY_CTX starts with a null digest.
type ecPKeyContext struct {
	md *digest.MD
}

func (p *PKeyContext) pkeyECVerify(sig, tbs []byte) bool {
	return ecdsa.Verify(tbs, sig, p.pkey.EC)
}

func (p *PKeyContext) pkeyECCtrl(cmd pkeyControl, _ int, md *digest.MD) bool {
	dctx := &p.ec
	if cmd != ctrlMD {
		return false
	}
	mdType := md.Type()
	if mdType != digest.NIDSHA1 && mdType != digest.NIDSHA224 && mdType != digest.NIDSHA256 &&
		mdType != digest.NIDSHA384 && mdType != digest.NIDSHA512 {
		return false
	}
	dctx.md = md
	return true
}

func (key *PKey) assignECKey(method *pkeyASN1Method, pub *ec.PublicKey) bool {
	if pub == nil {
		return false
	}
	key.set0(method, pkeyData{EC: pub})
	return true
}

func (key *PKey) get0ECKey() *ec.PublicKey {
	if key.ID() != KeyEC {
		return nil
	}
	return key.EC
}

// The named group object represents the curve NID. nil is NID_undef.
func (key *PKey) GetECCurveNID() *ec.Group {
	ecKey := key.get0ECKey()
	if ecKey == nil {
		return nil
	}
	group := ecKey.Group
	if group == nil {
		return nil
	}
	return group
}

func (key *PKey) GetECPointConvForm() byte {
	ecKey := key.get0ECKey()
	if ecKey == nil {
		return 0
	}
	return ecKey.ConvForm
}
