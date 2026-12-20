package mlkem

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"testing"
)

func TestMLKEM768Reference(t *testing.T) {
	rng := rand.New(rand.NewSource(154))
	var input, output bytes.Buffer

	for i := 0; i < 128; i++ {
		var seed [SeedBytes]byte
		var entropy [32]byte
		if i != 0 {
			rng.Read(seed[:])
			rng.Read(entropy[:])
		}
		input.WriteByte('M')
		input.Write(seed[:])
		input.Write(entropy[:])
		var priv PrivateKey768
		var pub [PublicKeyBytes]byte
		generateKeyExternalSeed(&pub, &priv, &seed)
		output.Write(pub[:])
		var in, kr [64]byte
		copy(in[:32], entropy[:])
		copy(in[32:], priv.pub.publicKeyHash[:])
		hashG(&kr, in[:])
		var ciphertext [CiphertextBytes]byte
		encryptCPA(&ciphertext, &priv.pub, entropy[:], kr[32:])
		output.Write(ciphertext[:])
		output.Write(kr[:32])
		var secret [SharedSecretBytes]byte
		if !Decap768(&secret, ciphertext[:], &priv) || !bytes.Equal(secret[:], kr[:32]) {
			t.Fatal("decap failed")
		}
		output.Write(secret[:])
		ciphertext[int(binary.BigEndian.Uint16(entropy[:]))%len(ciphertext)] ^= 1
		if !Decap768(&secret, ciphertext[:], &priv) || bytes.Equal(secret[:], kr[:32]) {
			t.Fatal("implicit rejection failed")
		}
		output.Write(secret[:])
		if Decap768(&secret, ciphertext[1:], &priv) {
			t.Fatal("invalid length accepted")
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
	if digest := fmt.Sprintf("%x", sha256.Sum256(output.Bytes())); digest != "b2007902012156ca006b94a7705f31951e1ee60a2b7bc57ca82c7a9fcc0f0fa8" {
		t.Fatalf("reference digest %s", digest)
	}
}
