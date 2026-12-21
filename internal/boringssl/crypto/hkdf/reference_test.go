package hkdf

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"testing"

	md "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
)

func TestHKDFReference(t *testing.T) {
	rng := rand.New(rand.NewSource(154))
	var input, output bytes.Buffer

	for id, digest := range []*md.MD{md.SHA256(), md.SHA384()} {
		if Expand(digest, nil, nil, 255*md.Size(digest)+1) != nil {
			t.Fatal("oversize expansion accepted")
		}
		if ExpandLabel(digest, nil, string(make([]byte, 250)), nil, 1) != nil || ExpandLabel(digest, nil, "", make([]byte, 256), 1) != nil {
			t.Fatal("oversize label accepted")
		}
		for _, n := range []int{0, 1, 12, 16, 20, 32, 33, 48, 49, 64, 80, 121, 255, 1024, 255 * md.Size(digest)} {
			for i := 0; i < 16; i++ {
				input.WriteByte('K')
				secret, salt, info := make([]byte, 8*i), make([]byte, i*4), make([]byte, i*17)
				for _, data := range [][]byte{secret, salt, info} {
					rng.Read(data)
					input.Write([]byte{byte(len(data) >> 8), byte(len(data))})
					input.Write(data)
				}
				input.Write([]byte{byte(n >> 8), byte(n), byte(id)})
				output.Write(Extract(digest, secret, salt))
				output.Write(HKDF(digest, secret, salt, info, n))
				output.Write(ExpandLabel(digest, secret, "c hs traffic", info, n))
				output.Write(TLS1PRF(digest, secret, "c hs traffic", salt, info, n))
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
	if digest := fmt.Sprintf("%x", sha256.Sum256(output.Bytes())); digest != "a41e083a8cdd481fb1d0634c2d692aae91adc318ac83c2b15814f5f43a4b3780" {
		t.Fatalf("reference digest %s", digest)
	}
}

func TestExpandLabelBounds(t *testing.T) {
	secret := []byte("test secret")
	label := bytes.Repeat([]byte{'x'}, 249)
	context := bytes.Repeat([]byte{0x80}, 255)
	encoded := append([]byte{0, 32, 255}, "tls13 "...)
	encoded = append(encoded, label...)
	encoded = append(encoded, 255)
	encoded = append(encoded, context...)
	want := Expand(md.SHA256(), secret, encoded, 32)
	if got := ExpandLabel(md.SHA256(), secret, string(label), context, 32); len(got) != 32 || !bytes.Equal(got, want) {
		t.Fatal("maximum length label and context")
	}
	for _, n := range []int{-1, 255*sha256.Size + 1, 65536} {
		if ExpandLabel(md.SHA256(), secret, "", nil, n) != nil {
			t.Fatalf("accepted output length %d", n)
		}
	}
}
