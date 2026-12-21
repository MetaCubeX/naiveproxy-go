package aead

import (
	"bytes"
	"testing"
)

func TestBlockRanges(t *testing.T) {
	c, err := initChaCha20Poly1305(bytes.Repeat([]byte{0x37}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ad := []byte("additional data")
	for i, parts := range [][]int{
		nil, {0, 0}, {0, 17, 0}, {1, 63}, {65, 0, 63}, {128, 1},
		{3, 0, 17, 44, 0, 136, 0}, {129, 135, 0, 2},
	} {
		nonce := make([]byte, 12)
		nonce[0] = byte(i)
		var vecs []ioVec
		var input []byte
		for _, n := range parts {
			in := make([]byte, n)
			for j := range in {
				in[j] = byte(len(input))
				input = append(input, in[j])
			}
			vecs = append(vecs, ioVec{out: make([]byte, n), in: in})
		}
		if !isValid(vecs) || totalLength(vecs) != len(input) {
			t.Fatalf("%v: vector size", parts)
		}
		want := make([]byte, len(input)+c.Overhead())
		if n, err := SealInto(c, want, nonce, input, ad); err != nil || n != len(want) {
			t.Fatal(n, err)
		}
		var tag [16]byte
		if n, err := chacha20Poly1305SealV(c.(*aeadChaCha20Poly1305).key[:], vecs, tag[:], nonce, ad); err != nil || n != len(tag) {
			t.Fatalf("%v: seal wrote %d: %v", parts, n, err)
		}
		var actual []byte
		for i, v := range vecs {
			actual = append(actual, v.out...)
			vecs[i].in = v.out
		}
		if !bytes.Equal(append(actual, tag[:]...), want) {
			t.Fatalf("%v: reassembly", parts)
		}
		if !chacha20Poly1305OpenVDetached(c.(*aeadChaCha20Poly1305).key[:], vecs, nonce, tag[:], ad) {
			t.Fatalf("%v: open", parts)
		}
		actual = actual[:0]
		for _, v := range vecs {
			actual = append(actual, v.out...)
		}
		if !bytes.Equal(actual, input) {
			t.Fatalf("%v: in-place decryption", parts)
		}
	}
	if isValid([]ioVec{{in: []byte{1}}}) {
		t.Fatal("accepted different input and output lengths")
	}
}

func TestChaChaSealClearsFailedOutput(t *testing.T) {
	c, err := initChaCha20Poly1305(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	nonce, in, extra := make([]byte, 12), make([]byte, 17), []byte{23}
	for _, n := range []int{0, len(in) - 1, len(in), len(in) + 15} {
		for _, scatter := range []bool{false, true} {
			buf := bytes.Repeat([]byte{0xaa}, n+2)
			out := buf[1 : n+1]
			var got int
			if scatter {
				got, err = SealScatter(c, out, nonce, in, extra, nil)
			} else {
				got, err = SealInto(c, out, nonce, in, nil)
			}
			if got != 0 || err == nil || buf[0] != 0xaa || buf[n+1] != 0xaa || !bytes.Equal(out, make([]byte, n)) {
				t.Fatalf("wrong cleared range, size %d scatter %t", n, scatter)
			}
		}
	}
}
