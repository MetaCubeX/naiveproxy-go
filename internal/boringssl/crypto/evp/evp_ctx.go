// Copyright 2006-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/evp/evp_ctx.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package evp

import (
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/rsa"
)

// EVP_PKEY_CTX_METHOD entries used by the signature verifier.
type pkeyMethod struct {
	pkeyID        KeyID
	init          func(*PKeyContext) bool
	verify        func(*PKeyContext, []byte, []byte) bool
	verifyMessage func(*PKeyContext, []byte, []byte) bool
	ctrl          func(*PKeyContext, pkeyControl, int, digest.NID) bool
}

// crypto/evp/internal.h. In the verifier the only pointer-valued
// parameter passed to ctrl is a digest descriptor.
type pkeyControl int

const (
	ctrlMD            pkeyControl = 1
	ctrlRSAPadding    pkeyControl = 0x1000 + 1
	ctrlRSAPSSSaltLen pkeyControl = 0x1000 + 3
)

type pkeyOperation int

const (
	opUndefined     pkeyOperation = 0
	opSign          pkeyOperation = 1 << 3
	opVerify        pkeyOperation = 1 << 4
	opVerifyRecover pkeyOperation = 1 << 5
	opEncrypt       pkeyOperation = 1 << 6
	opDecrypt       pkeyOperation = 1 << 7
	opTypeSig                     = opSign | opVerify | opVerifyRecover
	opTypeCrypt                   = opEncrypt | opDecrypt
)

type PKeyContext struct {
	pmeth      *pkeyMethod
	key        *PKey
	operation  pkeyOperation
	padding    rsa.Padding
	md, mgf1MD digest.NID
	saltLen    int
}

func newPKeyContext(key *PKey) *PKeyContext {
	if key == nil || key.ameth == nil {
		return nil
	}
	if key.pkeyData == (pkeyData{}) {
		return nil
	}
	method := key.ameth.pkeyMethod
	if method == nil {
		return nil
	}
	return evpPKeyCtxNew(key, method)
}

func evpPKeyCtxNew(key *PKey, method *pkeyMethod) *PKeyContext {
	ctx := &PKeyContext{pmeth: method, operation: opUndefined, key: key}
	if method.init != nil && !method.init(ctx) {
		return nil
	}
	return ctx
}

func (p *PKeyContext) verifyInit() bool {
	if p == nil || p.pmeth == nil || (p.pmeth.verify == nil && p.pmeth.verifyMessage == nil) {
		return false
	}
	p.operation = opVerify
	return true
}

func (p *PKeyContext) verify(sig, md []byte) bool {
	if p == nil || p.pmeth == nil || p.pmeth.verify == nil {
		return false
	}
	if p.operation != opVerify {
		return false
	}
	return p.pmeth.verify(p, sig, md)
}

func (p *PKeyContext) ctrl(keyType KeyID, opType pkeyOperation, cmd pkeyControl, p1 int, p2 digest.NID) bool {
	if p == nil || p.pmeth == nil || p.pmeth.ctrl == nil {
		return false
	}
	if keyType != -1 && p.pmeth.pkeyID != keyType {
		return false
	}
	if p.operation == opUndefined {
		return false
	}
	if opType != -1 && (p.operation&opType) == 0 {
		return false
	}
	return p.pmeth.ctrl(p, cmd, p1, p2)
}

func (p *PKeyContext) setSignatureMD(md digest.NID) bool {
	return p.ctrl(-1, opTypeSig, ctrlMD, 0, md)
}
