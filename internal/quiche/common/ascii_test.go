package common

import "testing"

// ValidateAsciiCasefold in absl/strings/ascii.cc, including the short path.
func TestValidateAsciiCasefold(t *testing.T) {
	var chars, lowered [256]byte
	for i := range chars {
		c := byte(i)
		chars[i] = c
		lowered[i] = c
		if 'A' <= c && c <= 'Z' {
			lowered[i] = c + ('a' - 'A')
		}
		if got := ToLower(string(chars[i : i+1])); got != string(lowered[i:i+1]) {
			t.Fatalf("short input %x produced %x", c, got)
		}
	}
	if got := ToLower(string(chars[:])); got != string(lowered[:]) {
		t.Fatalf("long input produced %x", got)
	}
}
