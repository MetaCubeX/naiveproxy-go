package tlscbc

import (
	"crypto/sha1"
	"testing"
)

func TestSHA1MD32(t *testing.T) {
	var in [3*sha1.BlockSize + 1]byte
	for i := range in {
		in[i] = byte(i)
	}
	for _, n := range []int{0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 191, 192, 193} {
		expected := sha1.Sum(in[:n])
		for split := 0; split <= n; split++ {
			var s sha1Context
			var out [sha1.Size]byte
			s.init()
			s.update(in[:split])
			s.update(nil)
			s.update(in[split:n])
			s.final(&out)
			if out != expected || s.num != 0 || s.data != [sha1.BlockSize]byte{} {
				t.Fatalf("n=%d split=%d got %x, expected %x", n, split, out, expected)
			}
		}
	}
}

func TestSHA1MD32LengthCarry(t *testing.T) {
	var s sha1Context
	s.init()
	s.nl = 0xfffffff8
	s.update([]byte{1})
	if s.nl != 0 || s.nh != 1 {
		t.Fatalf("length words %x %x", s.nh, s.nl)
	}
}

func TestSHA1SecretSuffixLengthLimit(t *testing.T) {
	var s sha1Context
	var out [sha1.Size]byte
	s.init()
	s.nl = 0xfffffff8
	if sha1FinalWithSecretSuffix(&s, &out, []byte{1}, 0) {
		t.Fatal("accepted a public maximum length past UINT32_MAX")
	}
	s.nh, s.nl = 1, 0
	if sha1FinalWithSecretSuffix(&s, &out, nil, 0) {
		t.Fatal("accepted a nonzero high length word")
	}
	s.nh, s.nl = 0, 0
	data := []byte("test trailer")
	for i := 0; i <= len(data); i++ {
		s.init()
		if !sha1FinalWithSecretSuffix(&s, &out, data, i) || out != sha1.Sum(data[:i]) {
			t.Fatalf("length %d", i)
		}
	}
}
