// Copyright 2006-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/evp/evp_ctx.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package evp

import "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"

func evpPKeyCtxNew(key *PKey, method *pkeyMethod) *PKeyContext {
	ctx := &PKeyContext{pmeth: method, operation: opUndefined, pkey: key}
	if method.init != nil && !method.init(ctx) {
		return nil
	}
	return ctx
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

func (p *PKeyContext) ctrl(keyType KeyID, opType pkeyOperation, cmd pkeyControl, p1 int, p2 *digest.MD) bool {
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
