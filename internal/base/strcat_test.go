package base

import (
	"strings"
	"testing"
)

func TestJoinStringAndStrCat(t *testing.T) {
	for _, tc := range []struct {
		parts             []string
		sep, joined, flat string
	}{
		{nil, ", ", "", ""},
		{[]string{"", "", ""}, ".", "..", ""},
		{[]string{"x"}, " / ", "x", "x"},
		{[]string{"", "variant-1", "none"}, ", ", ", variant-1, none", "variant-1none"},
		{[]string{"A\x00B", "\x80", ""}, "\x00", "A\x00B\x00\x80\x00", "A\x00B\x80"},
		{[]string{"X", ": ", "v", "\r\n", "\r\n"}, "", "X: v\r\n\r\n", "X: v\r\n\r\n"},
	} {
		if got := JoinString(tc.parts, tc.sep); got != tc.joined {
			t.Fatalf("JoinString(%q,%q) = %q", tc.parts, tc.sep, got)
		}
		if got := StrCat(tc.parts); got != tc.flat {
			t.Fatalf("StrCat(%q) = %q", tc.parts, got)
		}
		var b strings.Builder
		b.WriteString("prefix: ")
		strAppendT(&b, tc.parts)
		if b.String() != "prefix: "+tc.flat {
			t.Fatalf("strAppendT(%q) = %q", tc.parts, b.String())
		}
	}
}
