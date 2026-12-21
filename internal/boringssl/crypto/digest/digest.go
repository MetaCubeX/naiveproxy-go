// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/digest/digest.cc.inc in NaiveProxy v154.0.8037.49-5.

package digest

import (
	"encoding"
	"hash"
)

// Context holds the digest portion of EVP_MD_CTX. The signature-specific
// PKEY context is stored with it in evp.MDContext.
type Context struct {
	md     *MD
	hash   hash.Hash
	active bool
}

func (md *MD) Type() NID {
	if md == nil {
		return Undef
	}
	return md.nid
}

func Size(md *MD) int {
	if md == nil {
		return 0
	}
	return md.mdSize
}

// CopyEx copies the digest state for callers which will append more data.
// Each SHA primitive in the method table supports binary state transfer.
func (c *Context) CopyEx(in *Context) bool {
	if in == nil || in.md == nil {
		return false
	}
	if c == in {
		return false
	}
	// Duplicate the source before replacing the destination. Failure must
	// leave the destination available to its caller.
	state, err := in.hash.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		return false
	}
	h := in.md.init()
	if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); err != nil {
		return false
	}
	*c = Context{md: in.md, hash: h, active: in.active}
	return true
}

func (c *Context) InitEx(md *MD) bool {
	if md == nil || md.init == nil {
		return false
	}
	// EVP_DigestInit_ex replaces all previous digest state. Reuse the
	// primitive when Reset is equivalent to initializing the same method.
	if c.md == md {
		c.hash.Reset()
	} else {
		c.md = md
		c.hash = md.init()
	}
	c.active = true
	return true
}

func (c *Context) Init(md *MD) bool {
	*c = Context{}
	return c.InitEx(md)
}

func (c *Context) Update(data []byte) bool {
	if !c.active {
		return false
	}
	_, err := c.hash.Write(data)
	return err == nil
}

// CopyAndFinal implements EVP_MD_CTX_copy_ex immediately followed by
// EVP_DigestFinal_ex. hash.Hash.Sum takes the snapshot and finishes it
// without changing the original. Use CopyEx for an independently writable
// branch of the digest.
func (c *Context) CopyAndFinal(mdOut []byte, size *int) bool {
	if c == nil || c.md == nil || !c.active || len(mdOut) < c.md.mdSize {
		return false
	}
	c.hash.Sum(mdOut[:0])
	if size != nil {
		*size = c.md.mdSize
	}
	return true
}

func (c *Context) FinalEx(mdOut []byte, size *int) bool {
	if !c.CopyAndFinal(mdOut, size) {
		return false
	}
	// Reset drops the accumulated digest state. Keep the method and
	// primitive for the next InitEx on this context.
	c.hash.Reset()
	c.active = false
	return true
}

func (c *Context) Final(out []byte, size *int) bool {
	ok := c.FinalEx(out, size)
	*c = Context{}
	return ok
}

func Digest(data, out []byte, size *int, md *MD) bool {
	var ctx Context
	return ctx.InitEx(md) && ctx.Update(data) && ctx.FinalEx(out, size)
}

func (c *Context) Get0MD() *MD {
	if c == nil {
		return nil
	}
	return c.md
}
