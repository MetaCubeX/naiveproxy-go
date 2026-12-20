package mem

import (
	"strings"
	"testing"
)

func TestASCII(t *testing.T) {
	const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const lower = "abcdefghijklmnopqrstuvwxyz"
	for i := 0; i < 256; i++ {
		c := byte(i)
		alpha := strings.IndexByte(upper+lower, c) >= 0
		digit := strings.IndexByte("0123456789", c) >= 0
		xdigit := strings.IndexByte("0123456789abcdefABCDEF", c) >= 0
		want := c
		if j := strings.IndexByte(upper, c); j >= 0 {
			want = lower[j]
		}
		if IsAlpha(c) != alpha || IsDigit(c) != digit || IsXDigit(c) != xdigit ||
			IsAlnum(c) != (alpha || digit) || ToLower(c) != want {
			t.Fatalf("bad ASCII classification for %02x", c)
		}
	}
}

func TestDuplicates(t *testing.T) {
	for _, input := range []string{"", "\x00", "word", "a\x00b", "\xff\x00\x7f"} {
		data := []byte(input)
		full := Memdup(data)
		short := Strndup(data)
		if len(data) != 0 {
			data[0] ^= 0xff
		}
		want, _, _ := strings.Cut(input, "\x00")
		if string(full) != input || short != want || (input == "" && full != nil) {
			t.Errorf("input %q: Memdup %q, Strndup %q", input, full, short)
		}
	}
}
