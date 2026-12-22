package aead

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"testing"
)

// Transcript generated with EVP_AEAD_CTX_init_with_direction,
// EVP_AEAD_CTX_seal_scatter and EVP_AEAD_CTX_open in the pinned libcrypto.
// Each operation includes the success flag, output length and, for record
// operations, the entire output buffer (including its untouched suffix).
func TestEVPAEADReference(t *testing.T) {
	var transcript bytes.Buffer
	emit := func(ok bool, n int, out []byte) {
		if ok {
			transcript.WriteByte(1)
		} else {
			transcript.WriteByte(0)
		}
		transcript.WriteByte(byte(n))
		transcript.Write(out)
	}
	for i, a := range []*Algorithm{AES128GCMTLS12(), AES256GCMTLS12(), AES128GCMTLS13(), AES256GCMTLS13(),
		ChaCha20Poly1305(), AES128CBCSHA1TLS(), AES256CBCSHA1TLS()} {
		key := make([]byte, MaxKeyLength)
		for j := range key {
			key[j] = byte(5 + i + 3*j)
		}
		for _, dir := range []Direction{Open, Seal} {
			for k := 0; k <= len(key); k++ {
				ctx, err := a.InitWithDirection(key[:k], dir)
				emit(err == nil, 0, nil)
				if (ctx == nil) != (err != nil) || (err == nil) != (k == a.KeyLength()) {
					t.Fatalf("algorithm %d, direction %d, key size %d, err %v", i, dir, k, err)
				}
			}
		}
		enc, err := a.InitWithDirection(key[:a.KeyLength()], Seal)
		if err != nil {
			t.Fatal(err)
		}
		dec, err := a.InitWithDirection(key[:a.KeyLength()], Open)
		if err != nil {
			t.Fatal(err)
		}
		for j := range key {
			key[j] = 0
		}
		in := bytes.Repeat([]byte{0x53}, 20)
		ad := bytes.Repeat([]byte{0x4f}, 11)
		var extra []byte
		var mask uint64
		if i >= 2 && i <= 4 {
			mask = 0x9af0abdccf5df875
			extra = []byte{23}
		}
		for _, seq := range []uint64{0, 1, 2, 6, 7, 8, 9, 10, 15, 16, 17, 18, 19, 20, 90, math.MaxUint64 - 1, math.MaxUint64} {
			nonce := bytes.Repeat([]byte{0x37}, a.NonceLength())
			binary.BigEndian.PutUint64(nonce[len(nonce)-8:], seq^mask)
			seal := func(ctx Context, capTag int, iv []byte) []byte {
				data := bytes.Repeat([]byte{0x2c}, 64)
				n, err := SealScatter(ctx, data[:len(in)+capTag], iv, in, extra, ad)
				emit(err == nil, n, data)
				if err != nil {
					return nil
				}
				return data[:len(in)+n]
			}
			if seq == 2 {
				seal(enc, 44, nonce[:len(nonce)-1])
			}
			if seq == 7 {
				seal(enc, 11, nonce)
			}
			if ct := seal(enc, 44, nonce); ct != nil {
				open := func(ctx Context, corrupt bool) {
					buf := bytes.Clone(ct[:64])
					if corrupt {
						buf[len(ct)-1] ^= 1
					}
					pt, err := OpenInto(ctx, buf[:len(ct)], nonce, buf[:len(ct)], ad)
					emit(err == nil, len(pt), buf)
				}
				open(dec, false)
				open(dec, true)
				if i >= 5 {
					open(enc, false)
				}
			}
			if i >= 5 {
				seal(dec, 44, nonce)
			}
			if i < 4 && seq == 10 {
				seal(enc, 44, nonce)
			}
		}
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(transcript.Bytes())); got != "cce8038cd93146016765539ea64a157b2c8ac8d37342764baa4ef55649841bac" {
		t.Fatalf("EVP_AEAD transcript mismatch (%d bytes), got %s", transcript.Len(), got)
	}
}

func TestOverlappingVectors(t *testing.T) {
	ctx, err := ChaCha20Poly1305().Init(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, ctx.NonceSize())
	for _, op := range []string{"seal", "scatter", "open"} {
		out := bytes.Repeat([]byte{1}, 64)
		in := out[1:33]
		var err error
		switch op {
		case "seal":
			_, err = SealInto(ctx, out, nonce, in, nil)
		case "scatter":
			_, err = SealScatter(ctx, out, nonce, in, nil, nil)
		case "open":
			_, err = OpenInto(ctx, out, nonce, in, nil)
		}
		if err == nil || !bytes.Equal(out, make([]byte, len(out))) {
			t.Fatalf("%s: overlapping vectors: %v, output %x", op, err, out)
		}
	}
}

func TestTagLength(t *testing.T) {
	for _, a := range []*Algorithm{AES128CBCSHA1TLS(), AES256CBCSHA1TLS(), AES128GCMTLS12(), AES256GCMTLS13(), ChaCha20Poly1305()} {
		ctx, err := a.InitWithDirection(make([]byte, a.KeyLength()), Seal)
		if err != nil {
			t.Fatal(err)
		}
		for n := 0; n <= 48; n++ {
			for _, extra := range []int{0, 1, 2, 17} {
				want := extra + 16
				if a == AES128CBCSHA1TLS() || a == AES256CBCSHA1TLS() {
					want = extra + 20 + 16 - (n+extra+20)%16
				}
				if got, ok := TagLength(ctx, n, extra); !ok || got != want {
					t.Fatalf("in %d extra %d: got %d, %t, want %d", n, extra, got, ok, want)
				}
			}
		}
		if got, ok := TagLength(ctx, 0, math.MaxInt); ok || got != 0 {
			t.Fatal("tag length overflow")
		}
		if a == AES128CBCSHA1TLS() || a == AES256CBCSHA1TLS() {
			if got, ok := TagLength(ctx, math.MaxInt, 1); ok || got != 0 {
				t.Fatal("input length overflow")
			}
		}
	}
}

func TestChaChaScatter(t *testing.T) {
	alg := ChaCha20Poly1305()
	ctx, err := alg.InitWithDirection(bytes.Repeat([]byte{0x43}, alg.KeyLength()), Seal)
	if err != nil {
		t.Fatal(err)
	}
	nonce, ad := make([]byte, alg.NonceLength()), []byte("additional data")
	for _, n := range []int{0, 1, 31, 63, 64, 65, 127, 128, 129, 16384} {
		for _, x := range []int{0, 1, 31, 63, 64, 65, 137} {
			binary.BigEndian.PutUint64(nonce[4:], uint64(n)<<16|uint64(x))
			in := bytes.Repeat([]byte{0x41}, n)
			extra := bytes.Repeat([]byte{0x23}, x)
			all := append(bytes.Clone(in), extra...)
			want := make([]byte, len(all)+ctx.Overhead())
			if got, err := SealInto(ctx, want, nonce, all, ad); err != nil || got != len(want) {
				t.Fatalf("contiguous length %d: %v", got, err)
			}
			for _, inPlace := range []bool{false, true} {
				out := bytes.Repeat([]byte{0xaa}, len(want)+1)
				plain := in
				if inPlace {
					copy(out, in)
					plain = out[:n]
				}
				suffix, err := SealScatter(ctx, out, nonce, plain, extra, ad)
				if err != nil || suffix != x+ctx.Overhead() || out[len(want)] != 0xaa || !bytes.Equal(out[:len(want)], want) {
					t.Fatalf("input %d extra %d in-place %t suffix %d: %v", n, x, inPlace, suffix, err)
				}
			}
		}
	}
}

func TestOpenShortTag(t *testing.T) {
	for _, alg := range []*Algorithm{ChaCha20Poly1305(), AES128GCMTLS12(), AES256GCMTLS13()} {
		ctx, err := alg.InitWithDirection(make([]byte, alg.KeyLength()), Open)
		if err != nil {
			t.Fatal(err)
		}
		nonce := make([]byte, alg.NonceLength())
		for n := 0; n < ctx.Overhead(); n++ {
			buf := bytes.Repeat([]byte{0xaa}, n+2)
			if got, err := OpenInto(ctx, buf[1:n+1], nonce, buf[1:n+1], nil); got != nil || err == nil ||
				buf[0] != 0xaa || buf[n+1] != 0xaa || !bytes.Equal(buf[1:n+1], make([]byte, n)) {
				t.Fatalf("wrong cleared range, size %d", n)
			}
		}
	}
}
