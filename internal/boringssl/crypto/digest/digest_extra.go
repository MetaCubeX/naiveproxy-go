// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/digest/digest_extra.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package digest

import bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"

// NIDs from include/openssl/nid.h. Only algorithm identity is needed here.
type NID int

const (
	Undef      NID = 0
	MD4        NID = 257
	MD5        NID = 4
	SHA1       NID = 64
	SHA224     NID = 675
	SHA256     NID = 672
	SHA384     NID = 673
	SHA512     NID = 674
	SHA512_256 NID = 962
	MD5SHA1    NID = 114
)

// The certificate parser recognizes the legacy algorithm identifiers.
// Only the six SHA methods are used for client digest operations.
var nidToDigestMapping = [...]*method{
	{nid: MD4}, {nid: MD5},
	&sha1Method, &sha224Method, &sha256Method,
	&sha384Method, &sha512Method, &sha512_256Method,
	{nid: MD5SHA1},
}

func methodForNID(nid NID) *method {
	if nid == Undef {
		return nil
	}
	for _, md := range nidToDigestMapping {
		if md.nid == nid {
			return md
		}
	}
	return nil
}

func GetDigestByNID(nid NID) NID {
	md := methodForNID(nid)
	if md == nil {
		return Undef
	}
	return md.nid
}

var mdOIDs = [...]struct {
	oid string
	nid NID
}{
	{"\x2a\x86\x48\x86\xf7\x0d\x02\x04", MD4},
	{"\x2a\x86\x48\x86\xf7\x0d\x02\x05", MD5},
	{"\x2b\x0e\x03\x02\x1a", SHA1},
	{"\x60\x86\x48\x01\x65\x03\x04\x02\x01", SHA256},
	{"\x60\x86\x48\x01\x65\x03\x04\x02\x02", SHA384},
	{"\x60\x86\x48\x01\x65\x03\x04\x02\x03", SHA512},
	{"\x60\x86\x48\x01\x65\x03\x04\x02\x04", SHA224},
}

func cbsToDigestNID(c *bs.CBS) NID {
	for _, md := range mdOIDs {
		if string(c.Data()) == md.oid {
			return md.nid
		}
	}
	return Undef
}

func ParseDigestAlgorithmNID(c *bs.CBS) NID {
	var algorithm, oid bs.CBS
	if !c.GetASN1(&algorithm, bs.Sequence) || !algorithm.GetASN1(&oid, bs.Object) {
		return Undef
	}
	ret := cbsToDigestNID(&oid)
	if ret == Undef {
		return Undef
	}
	if algorithm.Len() > 0 {
		var param bs.CBS
		if !algorithm.GetASN1(&param, bs.Null) || param.Len() != 0 || algorithm.Len() != 0 {
			return Undef
		}
	}
	return ret
}

func ParseDigestAlgorithm(c *bs.CBS) NID {
	nid := ParseDigestAlgorithmNID(c)
	if nid == Undef {
		return Undef
	}
	return GetDigestByNID(nid)
}

func marshalDigestAlgorithm(b *bs.CBB, md NID, withNull bool) bool {
	var algorithm, oid, null bs.CBB
	if !b.AddASN1(&algorithm, bs.Sequence) || !algorithm.AddASN1(&oid, bs.Object) {
		return false
	}
	found := false
	for _, entry := range mdOIDs {
		if md == entry.nid {
			if !oid.AddBytes([]byte(entry.oid)) {
				return false
			}
			found = true
			break
		}
	}
	if !found {
		return false
	}
	if (withNull && !algorithm.AddASN1(&null, bs.Null)) || !b.Flush() {
		return false
	}
	return true
}

func MarshalDigestAlgorithm(b *bs.CBB, md NID) bool { return marshalDigestAlgorithm(b, md, true) }

func MarshalDigestAlgorithmNoParams(b *bs.CBB, md NID) bool {
	return marshalDigestAlgorithm(b, md, false)
}
