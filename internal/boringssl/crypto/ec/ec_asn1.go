// Copyright 2002-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/ec/ec_asn1.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package ec

import bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"

// unknown distinguishes EC_R_UNKNOWN_GROUP from malformed parameters so
// eckey_pub_decode can try the next allowed curve only in the former case.
func ParseCurveName(c *bs.CBS, groups []*Group) (group *Group, unknown bool) {
	var named bs.CBS
	if !c.GetASN1(&named, bs.Object) {
		return nil, false
	}
	for _, g := range groups {
		if string(named.Data()) == g.OID {
			return g, false
		}
	}
	return nil, true
}

func MarshalCurveName(b *bs.CBB, g *Group) bool {
	if g.OID == "" {
		return false
	}
	return b.AddASN1Element(bs.Object, []byte(g.OID))
}

func PointToCBB(b *bs.CBB, key *PublicKey, form byte) bool {
	n := pointToOct(key, form, nil)
	if n == 0 {
		return false
	}
	var p []byte
	return b.AddSpace(&p, n) && pointToOct(key, form, p) == n
}
