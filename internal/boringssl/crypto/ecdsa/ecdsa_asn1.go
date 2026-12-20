// Copyright 2002-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/ecdsa/ecdsa_asn1.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package ecdsa

import (
	"bytes"
	"math/big"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bn"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
)

type Signature struct{ R, S big.Int }

func sigToFixed(key *ec.PublicKey, out []byte, outLen *int, sig *Signature) bool {
	group := key.Group
	if group == nil {
		return false
	}
	scalarLen := bn.NumBytes(group.Curve.Params().N)
	if len(out) < 2*scalarLen {
		return false
	}
	if sig.R.Sign() < 0 || !bn.ToBinPadded(out[:scalarLen], &sig.R) ||
		sig.S.Sign() < 0 || !bn.ToBinPadded(out[scalarLen:2*scalarLen], &sig.S) {
		return false
	}
	*outLen = 2 * scalarLen
	return true
}

func Verify(digest, encoded []byte, key *ec.PublicKey) bool {
	s := SigFromBytes(encoded)
	if s == nil {
		return false
	}
	der, ok := SigToBytes(s)
	if !ok || len(der) != len(encoded) || !bytes.Equal(encoded, der) {
		return false
	}
	var fixed [maxFixedLen]byte
	var fixedLen int
	return sigToFixed(key, fixed[:], &fixedLen, s) &&
		VerifyFixed(digest, fixed[:fixedLen], key)
}

func Size(key *ec.PublicKey) int {
	if key == nil {
		return 0
	}
	group := key.Group
	if group == nil {
		return 0
	}
	orderSize := bn.NumBytes(group.Curve.Params().N)
	return int(sigMaxLen(uint(orderSize)))
}

func SigParse(c *bs.CBS) *Signature {
	ret := new(Signature)
	var child bs.CBS
	if !c.GetASN1(&child, bs.Sequence) ||
		!bn.ParseASN1Unsigned(&child, &ret.R) ||
		!bn.ParseASN1Unsigned(&child, &ret.S) || child.Len() != 0 {
		return nil
	}
	return ret
}

func SigFromBytes(in []byte) *Signature {
	var c bs.CBS
	c.Init(in)
	ret := SigParse(&c)
	if ret == nil || c.Len() != 0 {
		return nil
	}
	return ret
}

func SigMarshal(b *bs.CBB, sig *Signature) bool {
	var child bs.CBB
	if !b.AddASN1(&child, bs.Sequence) ||
		!bn.MarshalASN1(&child, &sig.R) || !bn.MarshalASN1(&child, &sig.S) ||
		!b.Flush() {
		return false
	}
	return true
}

func SigToBytes(sig *Signature) ([]byte, bool) {
	var b bs.CBB
	var out []byte
	b.Zero()
	if !b.Init(0) || !SigMarshal(&b, sig) || !b.Finish(&out) {
		b.Cleanup()
		return nil, false
	}
	return out, true
}

func derLenLen(length uint) uint {
	if length < 0x80 {
		return 1
	}
	ret := uint(1)
	for length > 0 {
		ret++
		length >>= 8
	}
	return ret
}

func sigMaxLen(orderLen uint) uint {
	integerLen := 1 + derLenLen(orderLen+1) + 1 + orderLen
	if integerLen < orderLen {
		return 0
	}
	valueLen := 2 * integerLen
	if valueLen < integerLen {
		return 0
	}
	ret := 1 + derLenLen(valueLen) + valueLen
	if ret < valueLen {
		return 0
	}
	return ret
}
