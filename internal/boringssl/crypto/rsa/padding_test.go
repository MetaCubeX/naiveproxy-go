package rsa

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
)

func TestMGF1PartialDigest(t *testing.T) {
	seed := []byte("mask generation")
	var mask []byte
	for counter := byte(0); counter < 3; counter++ {
		sum := sha256.Sum256(append(seed, 0, 0, 0, counter))
		mask = append(mask, sum[:]...)
	}
	for _, n := range []int{0, 1, 31, 32, 33, 63, 64, 65, 95, 96} {
		buf := bytes.Repeat([]byte{0xff}, n+1)
		if !PKCS1MGF1(buf[:n], seed, digest.SHA256()) || !bytes.Equal(buf[:n], mask[:n]) || buf[n] != 0xff {
			t.Fatalf("unexpected mask or write past output at length %d", n)
		}
	}
}

func TestPKCS1Type1Padding(t *testing.T) {
	good := []byte{0, 1, 255, 255, 255, 255, 255, 255, 255, 255, 0, 3, 2, 1}
	var out [3]byte
	n := -1
	if !paddingCheckPKCS1Type1(out[:], &n, good) || n != len(out) || out != [3]byte{3, 2, 1} {
		t.Fatal("failed to remove a minimal valid type-1 header")
	}
	n = -1
	if paddingCheckPKCS1Type1(out[:2], &n, good) || n != -1 {
		t.Fatal("accepted short output")
	}
	for i := 0; i < 11; i++ {
		bad := bytes.Clone(good)
		bad[i] ^= 1
		if paddingCheckPKCS1Type1(out[:], &n, bad) || n != -1 {
			t.Fatalf("accepted invalid header at offset %d", i)
		}
		if paddingCheckPKCS1Type1(out[:], &n, good[:i]) || n != -1 {
			t.Fatalf("accepted header truncated at %d", i)
		}
	}
}

func TestPKCS1Type2Padding(t *testing.T) {
	var buf [13]byte
	plain := []byte{9, 17}
	if paddingAddPKCS1Type2(buf[:10], nil) || paddingAddPKCS1Type2(buf[:12], plain) {
		t.Fatal("accepted insufficient output space")
	}
	if !paddingAddPKCS1Type2(buf[:], plain) || buf[0] != 0 || buf[1] != 2 ||
		bytes.IndexByte(buf[2:10], 0) != -1 || buf[10] != 0 || !bytes.Equal(buf[11:], plain) {
		t.Fatal("invalid type-2 header or payload")
	}
}
