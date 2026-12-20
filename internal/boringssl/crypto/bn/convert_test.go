package bn

import (
	"bytes"
	"math/big"
	"testing"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func TestToBinPadded(t *testing.T) {
	for _, tc := range []struct {
		value int64
		size  int
		want  []byte
	}{
		{0, 0, nil},
		{0, 0, []byte{0, 0}},
		{128, 1, []byte{0x80}},
		{-257, 2, []byte{0, 1, 1}},
		{0x12345678, 4, []byte{0, 0x12, 0x34, 0x56, 0x78}},
	} {
		n := big.NewInt(tc.value)
		buf := bytes.Repeat([]byte{0xff}, len(tc.want))
		if NumBytes(n) != tc.size || !ToBinPadded(buf, n) || !bytes.Equal(buf, tc.want) {
			t.Errorf("value %d: width %d, output %x", tc.value, NumBytes(n), buf)
		}
	}
	buf := []byte{0xa5, 0xa5}
	if ToBinPadded(buf, big.NewInt(65536)) || !bytes.Equal(buf, []byte{0xa5, 0xa5}) {
		t.Fatal("undersized output was modified")
	}
	var b bs.CBB
	if !b.InitFixed(buf) || toCBBPadded(&b, 2, big.NewInt(65536)) || b.Len() != 2 ||
		!bytes.Equal(b.AsSpan(), []byte{0xa5, 0xa5}) {
		t.Fatal("CBB must claim space before checking the integer width")
	}
}

func TestMarshalASN1(t *testing.T) {
	for _, tc := range []struct {
		value int64
		want  []byte
	}{
		{0, []byte{2, 1, 0}},
		{127, []byte{2, 1, 127}},
		{128, []byte{2, 2, 0, 128}},
		{256, []byte{2, 2, 1, 0}},
		{65535, []byte{2, 3, 0, 255, 255}},
	} {
		var b bs.CBB
		if !b.Init(0) || !MarshalASN1(&b, big.NewInt(tc.value)) || !bytes.Equal(b.AsSpan(), tc.want) {
			t.Errorf("encoding %d", tc.value)
			continue
		}
		var c bs.CBS
		c.Init(b.AsSpan())
		var n big.Int
		if !ParseASN1Unsigned(&c, &n) || c.Len() != 0 || n.Int64() != tc.value {
			t.Errorf("decoding %d", tc.value)
		}
	}
	var b bs.CBB
	if !b.Init(0) || MarshalASN1(&b, big.NewInt(-1)) || b.Len() != 0 {
		t.Fatal("negative ASN.1 integer")
	}
}
