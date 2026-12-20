package base

import "testing"

func TestBase64EncodeAppend(t *testing.T) {
	for _, v := range []struct{ raw, expected string }{
		{"", ""}, {"f", "Zg=="}, {"fo", "Zm8="}, {"foo", "Zm9v"}, {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"}, {"\xfb\xff\xff\xfd\xff", "+////f8="},
	} {
		var buf [32]byte
		copy(buf[:], "Basic ")
		if got := string(Base64EncodeAppend(v.raw, buf[:6])); got != "Basic "+v.expected {
			t.Fatalf("encoding %x: %q", v.raw, got)
		}
		if got := Base64Encode(v.raw); got != v.expected {
			t.Fatalf("encoding %x: %q", v.raw, got)
		}
	}
}
