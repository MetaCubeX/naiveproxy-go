// Copyright 2002-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/ec/ec_asn1.cc at ac39ea6853833c1f18fd23614091d11855e71752.

// Package ec decodes elliptic curve identifiers and public points.
package ec

import (
	"crypto/elliptic"
	"math/big"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

type Group struct {
	OID   string
	Curve elliptic.Curve
}

var (
	P256 = Group{"\x2a\x86\x48\xce\x3d\x03\x01\x07", elliptic.P256()}
	P384 = Group{"\x2b\x81\x04\x00\x22", elliptic.P384()}
	P521 = Group{"\x2b\x81\x04\x00\x23", elliptic.P521()}
)

type PublicKey struct {
	Group    *Group
	X, Y     *big.Int
	ConvForm byte
}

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
