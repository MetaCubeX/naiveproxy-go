package ecdsa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
)

func TestDigestToScalar(t *testing.T) {
	for _, group := range []*ec.Group{&ec.P256, &ec.P384, &ec.P521} {
		params := group.Curve.Params()
		t.Run(params.Name, func(t *testing.T) {
			if got := digestToScalar(group, []byte{1, 2}); got.Int64() != 258 {
				t.Fatalf("short digest = %v", got)
			}
			full := bytes.Repeat([]byte{0xff}, 80)
			want := new(big.Int).Lsh(big.NewInt(1), uint(params.N.BitLen()))
			want.Sub(want, big.NewInt(1)).Sub(want, params.N)
			if got := digestToScalar(group, full); got.Cmp(want) != 0 {
				t.Fatalf("full digest = %x, want %x", got, want)
			}
		})
	}
}

func TestVerifyFixedScalars(t *testing.T) {
	for _, group := range []*ec.Group{&ec.P256, &ec.P384, &ec.P521} {
		params := group.Curve.Params()
		t.Run(params.Name, func(t *testing.T) {
			// With digest zero and r == s, the verification point equals the public key.
			key := &ec.PublicKey{Group: group, X: params.Gx, Y: params.Gy}
			var sig Signature
			sig.R.Set(params.Gx)
			sig.S.Set(params.Gx)
			der, ok := SigToBytes(&sig)
			if !ok || !Verify(nil, der, key) || Verify([]byte{1}, der, key) || Verify(nil, append(der, 0), key) {
				t.Fatal("DER verification or length check failed")
			}
			scalarLen := (params.N.BitLen() + 7) / 8
			fixed := make([]byte, 2*scalarLen)
			n := -1
			if sigToFixed(key, fixed[:len(fixed)-1], &n, &sig) || n != -1 ||
				!sigToFixed(key, fixed, &n, &sig) || n != len(fixed) ||
				!VerifyFixed(nil, fixed, key) || VerifyFixed(nil, fixed[1:], key) {
				t.Fatal("fixed-length conversion or verification failed")
			}
			for _, offset := range []int{0, scalarLen} {
				for _, invalid := range []*big.Int{big.NewInt(0), params.N} {
					bad := bytes.Clone(fixed)
					invalid.FillBytes(bad[offset : offset+scalarLen])
					if VerifyFixed(nil, bad, key) {
						t.Fatalf("invalid scalar %x at %d passed verification", invalid, offset)
					}
				}
			}
		})
	}
}

func TestECDSASize(t *testing.T) {
	if Size(nil) != 0 || Size(new(ec.PublicKey)) != 0 {
		t.Fatal("empty key returned signature size")
	}
	for group, want := range map[*ec.Group]int{&ec.P256: 72, &ec.P384: 104, &ec.P521: 141} {
		if got := Size(&ec.PublicKey{Group: group}); got != want {
			t.Fatalf("%s signature size %d, want %d", group.Curve.Params().Name, got, want)
		}
	}
	max := ^uint(0)
	for _, n := range []uint{max, max / 2, max/2 - uint(2+derLenLen(max/2))} {
		if got := sigMaxLen(n); got != 0 {
			t.Fatalf("sizing overflow at %d returned %d", n, got)
		}
	}
}

func TestSignatureEncodingOrder(t *testing.T) {
	key := &ec.PublicKey{Group: &ec.P256}
	var sig Signature
	sig.R.SetInt64(1)
	const width = 32
	for _, invalid := range []*big.Int{big.NewInt(-1), new(big.Int).Lsh(big.NewInt(1), 8*width)} {
		sig.S.Set(invalid)
		fixed := bytes.Repeat([]byte{0xa5}, 2*width)
		want := bytes.Clone(fixed)
		sig.R.FillBytes(want[:width])
		n := -1
		if sigToFixed(key, fixed, &n, &sig) || n != -1 || !bytes.Equal(fixed, want) {
			t.Fatalf("second component %v: length %d, output %x", invalid, n, fixed)
		}
		if invalid.Sign() < 0 {
			if der, ok := SigToBytes(&sig); ok || der != nil {
				t.Fatal("negative component encoded")
			}
		}
	}
}
