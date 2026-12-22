package aead

import (
	"bytes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"testing"
)

func TestCBCReference(t *testing.T) {
	rng := rand.New(rand.NewSource(154))
	var input, output bytes.Buffer

	for _, keyLen := range []int{16, 32} {
		for n := 0; n <= 660; n++ {
			msgLen := n
			if n == 660 {
				// The record layer enforces the TLS limit. The AEAD itself
				// also opens ciphertext that grows past 65535 after sealing.
				msgLen = 65535
			} else if n >= 640 {
				msgLen = 16384 - (n - 640)
			}
			key, iv, ad, msg := make([]byte, keyLen+20), make([]byte, 16), make([]byte, 11), make([]byte, msgLen)
			input.WriteByte('B')
			for _, p := range [][]byte{key, iv, ad, msg} {
				rng.Read(p)
				input.Write([]byte{byte(len(p) >> 8), byte(len(p))})
				input.Write(p)
			}
			enc := testTLSContext(t, key, true)
			c := testTLSContext(t, key, false)
			ct := enc.sealForTest(nil, iv, msg, ad)
			output.Write(ct)
			if len(ct) != msgLen+enc.TagLen(msgLen) {
				t.Fatal("tag length")
			}
			pt, err := OpenInto(c, make([]byte, len(ct)), iv, ct, ad)
			if err != nil || !bytes.Equal(pt, msg) {
				t.Fatalf("open len %d: %v", msgLen, err)
			}
			ct[len(ct)-1] ^= 1
			if _, err := OpenInto(c, make([]byte, len(ct)), iv, ct, ad); err == nil {
				t.Fatal("bad ciphertext accepted")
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
	if digest := fmt.Sprintf("%x", sha256.Sum256(output.Bytes())); digest != "e60ca90078d8b841352c02f0ff000db94b11100494bbca1e4a4a596711e44582" {
		t.Fatalf("reference digest %s", digest)
	}
}

// Verify every valid pad size, including non-minimal TLS padding.
func TestPaddingLengths(t *testing.T) {
	c := testTLSContext(t, make([]byte, sha1.Size+16), false)
	iv, ad := make([]byte, 16), make([]byte, 11)
	for n := 1; n <= 256; n++ {
		dataLen := 512 - n - sha1.Size
		var record [512]byte
		h := hmac.New(sha1.New, c.macKey[:])
		h.Write(ad)
		h.Write([]byte{byte(dataLen >> 8), byte(dataLen)})
		h.Write(record[:dataLen])
		copy(record[dataLen:], h.Sum(nil))
		for j := len(record) - n; j < len(record); j++ {
			record[j] = byte(n - 1)
		}
		for _, good := range []bool{true, false} {
			if !good {
				record[len(record)-n] ^= 1
			}
			in := record
			cipher.NewCBCEncrypter(c.block, iv).CryptBlocks(in[:], in[:])
			msg, err := OpenInto(c, in[:], iv, in[:], ad)
			if (err == nil) != good || good && len(msg) != dataLen {
				t.Fatalf("padding %d expected %v, got len=%d err=%v", n, good, len(msg), err)
			}
		}
	}
}
