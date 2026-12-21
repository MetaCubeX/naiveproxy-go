package aead

import (
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/chacha"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/poly1305"

	"bytes"
	"crypto/sha256"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"testing"
)

func TestChaCha20Poly1305Reference(t *testing.T) {
	rng := rand.New(rand.NewSource(154))
	var input, output bytes.Buffer

	if _, err := initChaCha20Poly1305(nil); err == nil {
		t.Fatal("short key accepted")
	}
	for _, n := range []int{0, 1, 2, 7, 8, 14, 15, 16, 17, 19, 30, 31, 32, 33, 61, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1200, 16384, 65535} {
		for _, adLen := range []int{0, 1, 5, 12, 13, 15, 16, 17, 63, 64, 65, 129} {
			var key [32]byte
			var nonce [12]byte
			rng.Read(key[:])
			rng.Read(nonce[:])
			ad, msg := make([]byte, adLen), make([]byte, n)
			rng.Read(ad)
			rng.Read(msg)
			input.WriteByte('C')
			input.Write(key[:])
			input.Write(nonce[:])
			for _, data := range [][]byte{ad, msg} {
				input.Write([]byte{byte(len(data) >> 8), byte(len(data))})
				input.Write(data)
			}
			ct := make([]byte, n)
			chacha.ChaCha20(ct, msg, key[:], nonce[:], 0xfefdfcfb)
			output.Write(ct)
			var state poly1305.State
			var tag [16]byte
			state.Init(&key)
			state.Update(ad)
			state.Update(msg)
			state.Finish(&tag)
			output.Write(tag[:])
			a, err := initChaCha20Poly1305(key[:])
			if err != nil {
				t.Fatal(err)
			}
			copy(ct, msg)
			sealed := make([]byte, len(ct)+a.Overhead())
			if n, err := SealInto(a, sealed, nonce[:], ct, ad); err != nil || n != len(sealed) {
				t.Fatal(n, err)
			}
			output.Write(sealed)
			sealed[n] ^= 1
			if _, err := OpenInto(a, ct, nonce[:], sealed, ad); err == nil {
				t.Fatal("bad tag accepted")
			}
			sealed[n] ^= 1
			opened, err := OpenInto(a, sealed, nonce[:], sealed, ad)
			if err != nil || !bytes.Equal(opened, msg) {
				t.Fatalf("size %d ad %d: %v", n, adLen, err)
			}
		}
	}

	if reference := os.Getenv("BORINGSSL_TLS_REFERENCE"); reference != "" {
		cmd := exec.Command(reference + "/primitives")
		cmd.Stdin = &input
		cmd.Stderr = os.Stderr
		want, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		if len(want) != output.Len() {
			t.Fatalf("reference length %d, Go %d", len(want), output.Len())
		}
		for i, c := range output.Bytes() {
			if c != want[i] {
				t.Fatalf("reference mismatch at byte %d: %x vs %x", i, c, want[i])
			}
		}
	}
	if digest := fmt.Sprintf("%x", sha256.Sum256(output.Bytes())); digest != "b083539cc3d53cdc1d1d1c1c93947cc7889662fffa32ab12775e8a92bf3e9d3d" {
		t.Fatalf("reference digest %s", digest)
	}
}
