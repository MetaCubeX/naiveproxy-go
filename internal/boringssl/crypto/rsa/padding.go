// Copyright 2005-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/fipsmodule/rsa/padding.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

package rsa

import (
	"bytes"
	"encoding/binary"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
)

const (
	PSSSaltLenDigest = -1
	PSSSaltLenAuto   = -2
)

func paddingCheckPKCS1Type1(out []byte, outLen *int, from []byte) bool {
	if len(from) < 2 {
		return false
	}
	if from[0] != 0 || from[1] != 1 {
		return false
	}
	pad := 2
	for ; pad < len(from); pad++ {
		if from[pad] == 0 {
			break
		}
		if from[pad] != 0xff {
			return false
		}
	}
	if pad == len(from) {
		return false
	}
	if pad < 2+8 {
		return false
	}
	pad++
	if len(from)-pad > len(out) {
		return false
	}
	copy(out, from[pad:])
	*outLen = len(from) - pad
	return true
}

func PKCS1MGF1(out, seed []byte, md digest.NID) bool {
	var ctx digest.Context
	mdLen := digest.Size(md)
	if mdLen == 0 {
		return false
	}
	var counter [4]byte
	for i := uint32(0); len(out) > 0; i++ {
		binary.BigEndian.PutUint32(counter[:], i)
		if !ctx.InitEx(md) || !ctx.Update(seed) || !ctx.Update(counter[:]) {
			return false
		}
		if mdLen <= len(out) {
			if !ctx.FinalEx(out, nil) {
				return false
			}
			out = out[mdLen:]
		} else {
			var tail [digest.MaxMDSize]byte
			if !ctx.FinalEx(tail[:], nil) {
				return false
			}
			copy(out, tail[:len(out)])
			out = nil
		}
	}
	return true
}

func VerifyPKCS1PSSMGF1(key *PublicKey, mHash []byte, md, mgf1MD digest.NID, em []byte, saltLen int) bool {
	if mgf1MD == digest.Undef {
		mgf1MD = md
	}
	var ctx digest.Context
	hLen := digest.Size(md)
	if hLen == 0 || len(mHash) != hLen {
		return false
	}
	switch saltLen {
	case PSSSaltLenDigest:
		saltLen = hLen
	case PSSSaltLenAuto:
	default:
		if saltLen < 0 {
			return false
		}
	}
	msBits := (key.Bits() - 1) & 7
	emLen := key.Size()
	if len(em) != emLen || emLen == 0 {
		return false
	}
	if em[0]&(0xff<<msBits) != 0 {
		return false
	}
	if msBits == 0 {
		em = em[1:]
		emLen--
	}
	// Subtract the fixed overhead first to avoid overflowing Go's int
	// for large salt lengths.
	if emLen < hLen+2 || (saltLen >= 0 && saltLen > emLen-hLen-2) {
		return false
	}
	if em[emLen-1] != 0xbc {
		return false
	}
	maskedDBLen := emLen - hLen - 1
	h := em[maskedDBLen : emLen-1]
	db := make([]byte, maskedDBLen)
	if !PKCS1MGF1(db, h, mgf1MD) {
		return false
	}
	for i := range db {
		db[i] ^= em[i]
	}
	if msBits != 0 {
		db[0] &= 0xff >> (8 - msBits)
	}
	saltStart := 0
	for db[saltStart] == 0 && saltStart < maskedDBLen-1 {
		saltStart++
	}
	if db[saltStart] != 1 {
		return false
	}
	saltStart++
	if saltLen >= 0 && maskedDBLen-saltStart != saltLen {
		return false
	}
	var hPrime [digest.MaxMDSize]byte
	var zeros [8]byte
	if !ctx.InitEx(md) || !ctx.Update(zeros[:]) ||
		!ctx.Update(mHash) || !ctx.Update(db[saltStart:]) ||
		!ctx.FinalEx(hPrime[:], nil) {
		return false
	}
	if !bytes.Equal(hPrime[:hLen], h) {
		return false
	}
	return true
}
