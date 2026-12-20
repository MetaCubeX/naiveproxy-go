// Copyright 2006-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/fipsmodule/digestsign/digestsign.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

package evp

import "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"

type MDContext struct {
	hash digest.Context
	pctx *PKeyContext
}

func usesPrehash(pctx *PKeyContext) bool { return pctx.pmeth.verify != nil }

func (c *MDContext) doSigverInit(out **PKeyContext, md digest.NID, key *PKey) bool {
	pctx := newPKeyContext(key)
	if pctx == nil {
		return false
	}
	if !pctx.verifyInit() {
		return false
	}
	if md != digest.Undef && !pctx.setSignatureMD(md) {
		return false
	}

	if usesPrehash(pctx) {
		if md == digest.Undef {
			return false
		}
		if !c.hash.InitEx(md) {
			return false
		}
	} else {
		*c = MDContext{}
	}
	c.pctx = pctx
	if out != nil {
		*out = c.pctx
	}
	return true
}

func (c *MDContext) DigestVerifyInit(out **PKeyContext, md digest.NID, key *PKey) bool {
	return c.doSigverInit(out, md, key)
}

func (c *MDContext) DigestVerifyUpdate(data []byte) bool {
	if !usesPrehash(c.pctx) {
		return false
	}
	return c.hash.Update(data)
}

func (c *MDContext) DigestVerifyFinal(sig []byte) bool {
	if !usesPrehash(c.pctx) {
		return false
	}
	var md [digest.MaxMDSize]byte
	var mdLen int
	return c.hash.CopyAndFinal(md[:], &mdLen) &&
		c.pctx.verify(sig, md[:mdLen])
}

func (c *MDContext) DigestVerify(sig, data []byte) bool {
	if usesPrehash(c.pctx) {
		return c.DigestVerifyUpdate(data) && c.DigestVerifyFinal(sig)
	}
	if c.pctx.pmeth.verifyMessage == nil {
		return false
	}
	return c.pctx.pmeth.verifyMessage(c.pctx, sig, data)
}
