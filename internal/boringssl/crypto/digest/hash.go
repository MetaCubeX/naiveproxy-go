// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/digest/digests.cc.inc in NaiveProxy v154.0.8037.49-5.

// Package digest selects SHA primitives for certificate and TLS verification.
package digest

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
)

const MaxMDSize = 64 // EVP_MAX_MD_SIZE from include/openssl/digest.h.

// Each EVP_MD binds a fixed output size and its init, update and final
// primitives. The latter two are methods on the returned hash.
type method struct {
	nid    NID
	mdSize int
	init   func() hash.Hash
}

var sha1Method = method{SHA1, sha1.Size, sha1.New}
var sha224Method = method{SHA224, sha256.Size224, sha256.New224}
var sha256Method = method{SHA256, sha256.Size, sha256.New}
var sha384Method = method{SHA384, sha512.Size384, sha512.New384}
var sha512Method = method{SHA512, sha512.Size, sha512.New}
var sha512_256Method = method{SHA512_256, sha512.Size256, sha512.New512_256}

// HashFunc returns the SHA constructor used by the Go HMAC primitive.
func (md NID) HashFunc() func() hash.Hash {
	m := methodForNID(md)
	if m == nil {
		return nil
	}
	return m.init
}
