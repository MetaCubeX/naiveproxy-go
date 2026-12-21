// Copyright 2011-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/fipsmodule/ec/oct.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

package ec

import (
	"math/big"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bn"
)

const (
	PointConversionCompressed   = 2
	PointConversionUncompressed = 4
)

func pointByteLen(group *Group, form byte) int {
	if form != PointConversionCompressed && form != PointConversionUncompressed {
		return 0
	}
	fieldLen := bn.NumBytes(group.Curve.Params().P)
	outputLen := 1 + fieldLen
	if form == PointConversionUncompressed {
		outputLen += fieldLen
	}
	return outputLen
}

func pointToBytes(key *PublicKey, form byte, out []byte) int {
	outputLen := pointByteLen(key.Group, form)
	if outputLen == 0 || len(out) < outputLen {
		return 0
	}
	fieldLen := bn.NumBytes(key.Group.Curve.Params().P)
	key.X.FillBytes(out[1 : 1+fieldLen])
	if form == PointConversionUncompressed {
		key.Y.FillBytes(out[1+fieldLen : outputLen])
		out[0] = form
	} else {
		out[0] = form + byte(key.Y.Bit(0))
	}
	return outputLen
}

func pointFromUncompressed(group *Group, in []byte) (*big.Int, *big.Int) {
	fieldLen := bn.NumBytes(group.Curve.Params().P)
	if len(in) != 1+2*fieldLen || in[0] != PointConversionUncompressed {
		return nil, nil
	}
	x := felemFromBytes(group, in[1:1+fieldLen])
	if x == nil {
		return nil, nil
	}
	y := felemFromBytes(group, in[1+fieldLen:])
	if y == nil {
		return nil, nil
	}
	return pointSetAffineCoordinates(group, x, y)
}

func pointFromCompressed(group *Group, in []byte) (*big.Int, *big.Int) {
	fieldLen := bn.NumBytes(group.Curve.Params().P)
	if len(in) != 1+fieldLen || in[0]&^1 != PointConversionCompressed {
		return nil, nil
	}
	yBit := uint(in[0] & 1)
	x := felemFromBytes(group, in[1:])
	if x == nil {
		return nil, nil
	}
	return pointSetCompressedCoordinates(group, x, yBit)
}

func simpleOctToPoint(g *Group, in []byte) (*big.Int, *big.Int) {
	if len(in) == 0 {
		return nil, nil
	}
	if in[0] == PointConversionUncompressed {
		return pointFromUncompressed(g, in)
	}
	return pointFromCompressed(g, in)
}

func pointToOct(key *PublicKey, form byte, buf []byte) int {
	if key.Group == nil || key.X == nil || key.Y == nil || key.X.Sign() == 0 && key.Y.Sign() == 0 {
		return 0
	}
	if buf == nil {
		return pointByteLen(key.Group, form)
	}
	return pointToBytes(key, form, buf)
}

// EC_KEY_oct2key in fipsmodule/ec/ec_key.cc.inc uses a fresh point.
func OctToKey(key *PublicKey, in []byte) bool {
	if key.Group == nil {
		return false
	}
	x, y := simpleOctToPoint(key.Group, in)
	if x == nil || y == nil {
		return false
	}
	key.X, key.Y = x, y
	return true
}
