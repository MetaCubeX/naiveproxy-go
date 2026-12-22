// Copyright 2006-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/evp/p_rsa.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package evp

import (
	"crypto/subtle"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/rsa"
)

const oidRSAEncryption = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"

var RSA = &PKeyAlgorithm{method: &pkeyASN1Method{
	id: KeyRSA, oid: oidRSAEncryption,
	pkeyMethod: &pkeyMethod{
		pkeyID: KeyRSA,
		init:   (*PKeyContext).pkeyRSAInit,
		verify: (*PKeyContext).pkeyRSAVerify,
		ctrl:   (*PKeyContext).pkeyRSACtrl,
	},
	pubDecode: rsaPubDecode, pubEncode: rsaPubEncode,
	pkeySize: intRSASize, pkeyBits: rsaBits,
}}

func rsaPubEncode(out *bs.CBB, key *PKey) bool {
	var spki, algorithm, null, keyBitstring bs.CBB
	if !out.AddASN1(&spki, bs.Sequence) ||
		!spki.AddASN1(&algorithm, bs.Sequence) ||
		!algorithm.AddASN1Element(bs.Object, []byte(key.ameth.oid)) ||
		!algorithm.AddASN1(&null, bs.Null) ||
		!spki.AddASN1(&keyBitstring, bs.BitString) ||
		!keyBitstring.AddU8(0) ||
		!rsa.MarshalPublicKey(&keyBitstring, key.RSA) ||
		!out.Flush() {
		return false
	}
	return true
}

func rsaPubDecode(alg *PKeyAlgorithm, out *PKey, params, key *bs.CBS) decodeResult {
	var null bs.CBS
	if !params.GetASN1(&null, bs.Null) || null.Len() != 0 || params.Len() != 0 {
		return decodeError
	}
	pub := rsa.PublicKeyFromBytes(key.Data())
	if pub == nil {
		return decodeError
	}
	out.assignRSA(alg.method, pub)
	return decodeOK
}

func intRSASize(key *PKey) int { return key.RSA.Size() }
func rsaBits(key *PKey) int    { return key.RSA.Bits() }

type rsaPKeyContext struct {
	padMode rsa.Padding
	md      *digest.MD
	mgf1MD  *digest.MD
	saltLen int
}

func (p *PKeyContext) pkeyRSAInit() bool {
	// The verifier accepts rsaEncryption keys. RSA_PKEY_CTX's defaults
	// apply without the additional restrictions for RSA-PSS-only keys.
	p.rsa = rsaPKeyContext{padMode: rsa.PKCS1Padding, saltLen: rsa.PSSSaltLenDigest}
	return true
}

func (p *PKeyContext) pkeyRSAVerify(sig, tbs []byte) bool {
	rctx := &p.rsa
	key := p.pkey.RSA
	if rctx.md != nil {
		switch rctx.padMode {
		case rsa.PKCS1Padding:
			return rsa.Verify(rctx.md.Type(), tbs, sig, key)
		case rsa.PKCS1PSSPadding:
			return rsa.VerifyPSSMGF1(key, tbs, rctx.md, rctx.mgf1MD, rctx.saltLen, sig)
		default:
			return false
		}
	}
	var rsLen int
	keyLen := p.pkey.Size()
	tbuf := make([]byte, keyLen)
	if !rsa.VerifyRaw(key, &rsLen, tbuf, sig, rctx.padMode) {
		return false
	}
	if rsLen != len(tbs) || subtle.ConstantTimeCompare(tbs, tbuf[:rsLen]) != 1 {
		return false
	}
	return true
}

func checkPaddingMD(md *digest.MD, padding rsa.Padding) bool {
	if md == nil {
		return true
	}
	if padding == rsa.NoPadding {
		return false
	}
	return true
}

func isKnownPadding(mode rsa.Padding) bool {
	switch mode {
	case rsa.PKCS1Padding, rsa.NoPadding, rsa.PKCS1OAEPPadding, rsa.PKCS1PSSPadding:
		return true
	default:
		return false
	}
}

// pkey_rsa_ctrl for EVP_PKEY_OP_VERIFY and unrestricted RSA keys.
func (p *PKeyContext) pkeyRSACtrl(cmd pkeyControl, p1 int, md *digest.MD) bool {
	rctx := &p.rsa
	switch cmd {
	case ctrlRSAPadding:
		mode := rsa.Padding(p1)
		if !isKnownPadding(mode) || !checkPaddingMD(rctx.md, mode) ||
			(mode == rsa.PKCS1PSSPadding && p.operation&(opSign|opVerify) == 0) ||
			(mode == rsa.PKCS1OAEPPadding && p.operation&opTypeCrypt == 0) {
			return false
		}
		if mode == rsa.PKCS1OAEPPadding && rctx.md == nil {
			rctx.md = digest.SHA1()
		}
		rctx.padMode = mode
		return true
	case ctrlRSAPSSSaltLen:
		if rctx.padMode != rsa.PKCS1PSSPadding {
			return false
		}
		if p1 < 0 {
			if p1 != rsa.PSSSaltLenDigest && p1 != rsa.PSSSaltLenAuto {
				return false
			}
		}
		rctx.saltLen = p1
		return true
	case ctrlMD:
		if !checkPaddingMD(md, rctx.padMode) {
			return false
		}
		rctx.md = md
		return true
	default:
		return false
	}
}

func (key *PKey) assignRSA(method *pkeyASN1Method, pub *rsa.PublicKey) bool {
	if pub == nil {
		return false
	}
	key.set0(method, pkeyData{RSA: pub})
	return true
}

func (key *PKey) Get0RSA() *rsa.PublicKey {
	if key.ID() != KeyRSA {
		return nil
	}
	return key.RSA
}

func (p *PKeyContext) rsaOrRSAPSSCtrl(opType pkeyOperation, cmd pkeyControl, p1 int) bool {
	if p == nil || p.pmeth == nil || p.pmeth.ctrl == nil {
		return false
	}
	if p.pmeth.pkeyID != KeyRSA {
		return false
	}
	return p.ctrl(-1, opType, cmd, p1, nil)
}

func (p *PKeyContext) SetRSAPadding(mode rsa.Padding) bool {
	return p.rsaOrRSAPSSCtrl(-1, ctrlRSAPadding, int(mode))
}

func (p *PKeyContext) SetRSAPSSSaltLen(n int) bool {
	return p.rsaOrRSAPSSCtrl(opSign|opVerify, ctrlRSAPSSSaltLen, n)
}
