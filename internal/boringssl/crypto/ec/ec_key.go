// Copyright 2002-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/ec/ec_key.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

package ec

import "math/big"

// PublicKey holds the public fields of ECKey in fipsmodule/ec/internal.h.
// The point shares the key's group. Its coordinates are affine.
type PublicKey struct {
	Group    *Group
	X, Y     *big.Int
	ConvForm byte
}

// OctToKey decodes into a fresh point. On failure, the key keeps its
// original coordinates and conversion form.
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
