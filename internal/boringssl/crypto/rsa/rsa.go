// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/fipsmodule/rsa/rsa.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

// Package rsa parses RSA public keys and implements the client RSA operations.
package rsa

import (
	"bytes"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bn"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
)

func (key *PublicKey) Bits() int { return key.N.BitLen() }

func (key *PublicKey) Size() int { return bn.NumBytes(key.N) }

const sslSigLength = 36

var pkcs1SigPrefixes = [...]struct {
	nid     digest.NID
	hashLen int
	prefix  string
}{
	{digest.NIDMD5, 16, "\x30\x20\x30\x0c\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x05\x05\x00\x04\x10"},
	{digest.NIDSHA1, 20, "\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14"},
	{digest.NIDSHA224, 28, "\x30\x2d\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x04\x05\x00\x04\x1c"},
	{digest.NIDSHA256, 32, "\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20"},
	{digest.NIDSHA384, 48, "\x30\x41\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\x04\x30"},
	{digest.NIDSHA512, 64, "\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40"},
}

func checkDigestSize(nid digest.NID, digestLen int) bool {
	if nid == digest.NIDMD5SHA1 {
		if digestLen != sslSigLength {
			return false
		}
		return true
	}
	for _, sigPrefix := range pkcs1SigPrefixes {
		if sigPrefix.nid == nid {
			if digestLen != sigPrefix.hashLen {
				return false
			}
			return true
		}
	}
	return false
}

func AddPKCS1Prefix(nid digest.NID, hash []byte) ([]byte, bool) {
	if !checkDigestSize(nid, len(hash)) {
		return nil, false
	}
	if nid == digest.NIDMD5SHA1 {
		return hash, true
	}
	for _, sigPrefix := range pkcs1SigPrefixes {
		if sigPrefix.nid != nid {
			continue
		}
		prefix := sigPrefix.prefix
		prefixLen := len(prefix)
		signedMsgLen := prefixLen + len(hash)
		if signedMsgLen < prefixLen {
			return nil, false
		}
		signedMsg := make([]byte, signedMsgLen)
		copy(signedMsg, prefix)
		copy(signedMsg[prefixLen:], hash)
		return signedMsg, true
	}
	return nil, false
}

func verifyNoSelfTest(nid digest.NID, hash, sig []byte, key *PublicKey) bool {
	if key.N == nil || key.E == nil {
		return false
	}
	rsaSize := key.Size()
	if nid == digest.NIDMD5SHA1 && len(hash) != sslSigLength {
		return false
	}
	buf := make([]byte, rsaSize)
	var n int
	if !verifyRawNoSelfTest(key, &n, buf, sig, PKCS1Padding) {
		return false
	}
	signedMsg, ok := AddPKCS1Prefix(nid, hash)
	if !ok {
		return false
	}
	if n != len(signedMsg) || !bytes.Equal(buf[:n], signedMsg) {
		return false
	}
	return true
}

func Verify(nid digest.NID, hash, sig []byte, key *PublicKey) bool {
	return verifyNoSelfTest(nid, hash, sig, key)
}

func VerifyPSSMGF1(key *PublicKey, hash []byte, md, mgf1MD *digest.MD, saltLen int, sig []byte) bool {
	mdSize := digest.Size(md)
	if mdSize == 0 || len(hash) != mdSize {
		return false
	}
	if key.N == nil {
		return false
	}
	emLen := key.Size()
	em := make([]byte, emLen)
	if !VerifyRaw(key, &emLen, em, sig, NoPadding) {
		return false
	}
	if emLen != key.Size() {
		return false
	}
	return VerifyPKCS1PSSMGF1(key, hash, md, mgf1MD, em, saltLen)
}
