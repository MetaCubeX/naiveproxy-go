package common

import (
	"strings"
	"testing"
)

func TestIsValidSNI(t *testing.T) {
	for _, tc := range []struct {
		name  string
		valid bool
	}{
		{"", false},
		{"LOCALHOST", true},
		{"%61.example", true},
		{"a..example", false},
		{"0x7f.1", false},
		{"[::ffff:192.0.2.1]", false},
		{"name.1", false},
		{"例子.test", false},
		// QUICHE does not apply net::IsCanonicalizedHostCompliant's DNS label limit.
		{strings.Repeat("a", 64) + ".test", true},
	} {
		if got := IsValidSNI(tc.name); got != tc.valid {
			t.Errorf("IsValidSNI(%q) = %v, want %v", tc.name, got, tc.valid)
		}
	}
}
