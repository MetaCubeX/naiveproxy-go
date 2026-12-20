// Copyright 2018 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/ec/scalar.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

package ec

import (
	"math/big"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bn"
)

func ScalarFromBytes(group *Group, out *big.Int, in []byte) bool {
	order := group.Curve.Params().N
	if len(in) != bn.NumBytes(order) {
		return false
	}
	out.SetBytes(in)
	if out.Cmp(order) >= 0 {
		return false
	}
	return true
}
