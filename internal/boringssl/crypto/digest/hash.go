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

// MD is an EVP_MD. The hash returned by init implements update and final.
type MD struct {
	nid    NID
	mdSize int
	init   func() hash.Hash
}

var sha1Method = MD{NIDSHA1, sha1.Size, sha1.New}
var sha224Method = MD{NIDSHA224, sha256.Size224, sha256.New224}
var sha256Method = MD{NIDSHA256, sha256.Size, sha256.New}
var sha384Method = MD{NIDSHA384, sha512.Size384, sha512.New384}
var sha512Method = MD{NIDSHA512, sha512.Size, sha512.New}
var sha512_256Method = MD{NIDSHA512_256, sha512.Size256, sha512.New512_256}

func SHA1() *MD       { return &sha1Method }
func SHA224() *MD     { return &sha224Method }
func SHA256() *MD     { return &sha256Method }
func SHA384() *MD     { return &sha384Method }
func SHA512() *MD     { return &sha512Method }
func SHA512_256() *MD { return &sha512_256Method }

// HashFunc returns the SHA constructor used by the Go HMAC primitive.
func (md *MD) HashFunc() func() hash.Hash {
	if md == nil {
		return nil
	}
	return md.init
}
