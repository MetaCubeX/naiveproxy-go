// Copyright 2001-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/ec/ec.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

// Package ec decodes elliptic curve identifiers and public points.
package ec

import (
	"crypto/elliptic"
	"math/big"
)

const MaxBytes = 66 // EC_MAX_BYTES in fipsmodule/ec/internal.h.

// Group holds the OID and named-curve operations used by the client
// from ec_group_st in fipsmodule/ec/internal.h.
type Group struct {
	OID   string
	Curve elliptic.Curve
}

var (
	P256 = Group{"\x2a\x86\x48\xce\x3d\x03\x01\x07", elliptic.P256()}
	P384 = Group{"\x2b\x81\x04\x00\x22", elliptic.P384()}
	P521 = Group{"\x2b\x81\x04\x00\x23", elliptic.P521()}
)

func ySqrFromX(group *Group, x *big.Int) *big.Int {
	params := group.Curve.Params()
	out := new(big.Int).Mul(x, x)
	out.Sub(out, big.NewInt(3)) // All three supported curves have a = -3.
	out.Mul(out, x)
	out.Add(out, params.B)
	return out.Mod(out, params.P)
}

func pointSetAffineCoordinates(group *Group, x, y *big.Int) (*big.Int, *big.Int) {
	var lhs big.Int
	lhs.Mul(y, y)
	lhs.Mod(&lhs, group.Curve.Params().P)
	rhs := ySqrFromX(group, x)
	if lhs.Cmp(rhs) != 0 {
		return nil, nil
	}
	return x, y
}

func pointSetCompressedCoordinates(group *Group, x *big.Int, yBit uint) (*big.Int, *big.Int) {
	y2 := ySqrFromX(group, x)
	y := felemSqrt(group, y2, yBit)
	if y == nil {
		return nil, nil
	}
	return x, y
}

// PointMulScalarPublic computes gScalar*G + pScalar*p. The named-curve
// primitives return affine coordinates and use (0, 0) for infinity.
func PointMulScalarPublic(group *Group, gScalar *big.Int, p *PublicKey, pScalar *big.Int) (x, y *big.Int) {
	if gScalar == nil || pScalar == nil || p == nil {
		return nil, nil
	}
	curve := group.Curve
	if p.X == nil || p.Y == nil || !curve.IsOnCurve(p.X, p.Y) {
		return nil, nil
	}
	gx, gy := curve.ScalarBaseMult(gScalar.Bytes())
	px, py := curve.ScalarMult(p.X, p.Y, pScalar.Bytes())
	return curve.Add(gx, gy, px, py)
}

func getXCoordinateAsScalar(group *Group, x *big.Int) *big.Int {
	order := group.Curve.Params().N
	// The field modulus is smaller than twice the order on these curves.
	if x.Cmp(order) >= 0 {
		return new(big.Int).Sub(x, order)
	}
	return x
}

// CmpXCoordinate follows ec_GFp_simple_cmp_x_coordinate in simple.cc.inc.
func CmpXCoordinate(group *Group, x, y, r *big.Int) bool {
	if x.Sign() == 0 && y.Sign() == 0 {
		return false
	}
	return getXCoordinateAsScalar(group, x).Cmp(r) == 0
}
