// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/bn/convert.cc and crypto/fipsmodule/bn/{bn,bytes}.cc.inc
// in NaiveProxy v154.0.8037.49-5.

package bn

import (
	"math/big"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func NumBytes(n *big.Int) int { return (n.BitLen() + 7) / 8 }

// ToBinPadded writes the magnitude of n in big-endian order, padding with
// leading zero bytes. The output is unchanged if n does not fit.
func ToBinPadded(out []byte, n *big.Int) bool {
	if NumBytes(n) > len(out) {
		return false
	}
	n.FillBytes(out)
	return true
}

func toCBBPadded(out *bs.CBB, size int, n *big.Int) bool {
	var ptr []byte
	return out.AddSpace(&ptr, size) && ToBinPadded(ptr, n)
}
