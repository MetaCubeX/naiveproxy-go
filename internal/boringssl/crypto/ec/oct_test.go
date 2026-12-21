package ec

import (
	"bytes"
	"math/big"
	"testing"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func TestOctToKey(t *testing.T) {
	for _, group := range []*Group{&P256, &P384, &P521} {
		params := group.Curve.Params()
		t.Run(params.Name, func(t *testing.T) {
			fieldLen := (params.P.BitLen() + 7) / 8
			input := make([]byte, 1+fieldLen)
			input[0] = 2 | byte(params.Gy.Bit(0))
			params.Gx.FillBytes(input[1:])
			key := &PublicKey{Group: group}
			if !OctToKey(key, input) || key.X.Cmp(params.Gx) != 0 || key.Y.Cmp(params.Gy) != 0 {
				t.Fatal("could not recover generator")
			}
			input[0] ^= 1
			otherY := new(big.Int).Sub(params.P, params.Gy)
			if !OctToKey(key, input) || key.X.Cmp(params.Gx) != 0 || key.Y.Cmp(otherY) != 0 {
				t.Fatal("incorrect parity")
			}

			var builder bs.CBB
			var encoded []byte
			if !builder.Init(0) || !PointToCBB(&builder, key, PointConversionCompressed) ||
				!builder.Finish(&encoded) || !bytes.Equal(encoded, input) {
				t.Fatal("compressed round trip")
			}
			if !builder.Init(0) || PointToCBB(&builder, key, 6) || builder.Len() != 0 {
				t.Fatal("unsupported point conversion")
			}
			if !PointToCBB(&builder, key, PointConversionUncompressed) || !builder.Finish(&encoded) {
				t.Fatal("failed to encode public point")
			}
			if encoded[0] != 4 || !bytes.Equal(encoded[1:1+fieldLen], input[1:]) ||
				!OctToKey(key, encoded) || key.Y.Cmp(otherY) != 0 {
				t.Fatal("uncompressed round trip")
			}
			prevX, prevY := key.X, key.Y
			reject := func(in []byte) {
				t.Helper()
				if OctToKey(key, in) || key.X != prevX || key.Y != prevY {
					t.Fatal("invalid point changed the key")
				}
			}
			reject(nil)
			reject(input[:len(input)-1])
			reject(encoded[:len(encoded)-1])
			encoded[len(encoded)-1] ^= 1
			reject(encoded)
			params.P.FillBytes(encoded[1+fieldLen:])
			reject(encoded)
			params.P.FillBytes(input[1:])
			reject(input)
			// Select a public x for which x^3-3x+B has no square root.
			x := new(big.Int)
			for big.Jacobi(ySqrFromX(group, x), params.P) != -1 {
				x.Add(x, big.NewInt(1))
			}
			x.FillBytes(input[1:])
			reject(input)
		})
	}
}
