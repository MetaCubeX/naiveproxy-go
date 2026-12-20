package base64

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

func TestBlockEncoding(t *testing.T) {
	for _, tt := range []struct{ plain, encoded string }{
		{"", ""}, {"f", "Zg=="}, {"fo", "Zm8="}, {"foo", "Zm9v"}, {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"}, {"\xfb\xff\x00", "+/8A"},
	} {
		var n int
		if !EncodedLength(&n, len(tt.plain)) || n != len(tt.encoded)+1 {
			t.Fatal("invalid encoded length", tt)
		}
		out := bytes.Repeat([]byte{0xaa}, n)
		if size := EncodeBlock(out, []byte(tt.plain)); size != len(tt.encoded) || string(out) != tt.encoded+"\x00" {
			t.Fatalf("%q encoded as %q", tt.plain, out)
		}
		if !DecodedLength(&n, len(tt.encoded)) {
			t.Fatal(tt)
		}
		decoded := make([]byte, n)
		if !DecodeBase64(decoded, &n, []byte(tt.encoded)) || string(decoded[:n]) != tt.plain {
			t.Fatalf("%q decoded as %x", tt.encoded, decoded)
		}
		if len(decoded) > 0 && DecodeBase64(decoded[:len(decoded)-1], &n, []byte(tt.encoded)) {
			t.Fatal("accepted short destination", tt)
		}
		for i := range decoded {
			decoded[i] = 0xaa
		}
		if n = DecodeBlock(decoded, []byte(" \t"+tt.encoded+"\r\n")); n != len(decoded) || string(decoded[:len(tt.plain)]) != tt.plain || !bytes.Equal(decoded[len(tt.plain):], make([]byte, n-len(tt.plain))) {
			t.Fatal("incorrectly zero-padded block", tt)
		}
	}
	var n int
	for _, input := range []string{"x", "xxxxxx", "!!!!", "=AAA", "A=AA", "AA=A", "====", "AA==AA==", " A==", "\x80A=="} {
		if DecodeBase64(make([]byte, 32), &n, []byte(input)) || n != 0 {
			t.Fatal("accepted malformed input", input)
		}
	}
	if EncodedLength(&n, math.MaxInt) || EncodedLength(&n, -1) || DecodedLength(&n, -4) {
		t.Fatal("accepted invalid length")
	}
}

func TestStreaming(t *testing.T) {
	raw := []byte(strings.Repeat("foo", 32) + "fo")
	line := strings.Repeat("Zm9v", 16) + "\n"
	expected := line + line + "Zm8=\n"
	for split := 0; split <= len(raw); split++ {
		var ctx EncodeCtx
		ctx.EncodeInit()
		var out [200]byte
		var i, n int
		for _, part := range [][]byte{raw[:split], nil, raw[split:]} {
			ctx.EncodeUpdate(out[i:], &n, part)
			i += n
		}
		ctx.EncodeFinal(out[i:], &n)
		if string(out[:i+n]) != expected || out[i+n] != 0 {
			t.Fatalf("encode split=%d", split)
		}
	}
	encoded := []byte(" \t" + expected + "\r\n")
	for split := 0; split <= len(encoded); split++ {
		var ctx EncodeCtx
		ctx.DecodeInit()
		var out [200]byte
		var i, n int
		for _, part := range [][]byte{encoded[:split], nil, encoded[split:]} {
			if ctx.DecodeUpdate(out[i:], &n, part) < 0 {
				t.Fatalf("decode split=%d", split)
			}
			i += n
		}
		if ctx.DecodeFinal(&n) != 1 || n != 0 || !bytes.Equal(out[:i], raw) {
			t.Fatalf("final split=%d", split)
		}
		if ctx.DecodeUpdate(out[:], &n, []byte("Z")) != -1 || ctx.DecodeUpdate(out[:], &n, nil) != -1 || ctx.DecodeFinal(&n) != -1 {
			t.Fatal("data after end of stream accepted")
		}
	}
}

func TestConstantTimeMasks(t *testing.T) {
	for x := 0; x < 256; x++ {
		for y := 0; y < 256; y++ {
			var lt, eq byte
			if x < y {
				lt = 0xff
			}
			if x == y {
				eq = 0xff
			}
			a, b := byte(x), byte(y)
			if constantTimeLTArgs8(a, b) != lt || constantTimeEq8(a, b) != eq ||
				constantTimeSelect8(eq, 0xff, 0) != eq {
				t.Fatalf("bad mask for %x and %x", a, b)
			}
		}
	}
	for _, word := range []uint{1, 256, ^uint(0), ^uint(0)>>1 + 1} {
		if constantTimeEqW(word, word) != ^uint(0) || constantTimeIsZeroW(word) != 0 {
			t.Fatalf("bad word mask for %x", word)
		}
	}
}
