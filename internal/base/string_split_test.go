package base

import (
	"reflect"
	"testing"
)

func TestSplitStringPiece(t *testing.T) {
	for _, tc := range []struct {
		input, delimiter string
		whitespace       WhitespaceHandling
		result           SplitResult
		set, substring   []string
	}{
		{"", ",", KeepWhitespace, SplitWantAll, nil, []string{""}},
		{",,", ",", KeepWhitespace, SplitWantAll, []string{"", "", ""}, []string{"", "", ""}},
		{" \t", "", TrimWhitespace, SplitWantNonempty, nil, []string{" \t"}},
		{" \vA\r\n\t\f\r\nB\nC\r", "\r\n", TrimWhitespace, SplitWantNonempty, []string{"A", "B", "C"}, []string{"A", "B\nC"}},
		{"\u00a0X \n", " ", TrimWhitespace, SplitWantNonempty, []string{"\u00a0X"}, []string{"\u00a0X"}},
		{"a\xff\xef\xbf\xbdb", "\xff", KeepWhitespace, SplitWantAll, []string{"a", "\xef\xbf\xbdb"}, []string{"a", "\xef\xbf\xbdb"}},
		{"aba", "ab", KeepWhitespace, SplitWantAll, []string{"", "", "", ""}, []string{"", "a"}},
	} {
		if got := SplitStringPiece(tc.input, tc.delimiter, tc.whitespace, tc.result); !reflect.DeepEqual(got, tc.set) {
			t.Errorf("SplitStringPiece(%q, %q) = %q, want %q", tc.input, tc.delimiter, got, tc.set)
		}
		if got := SplitStringPieceUsingSubstr(tc.input, tc.delimiter, tc.whitespace, tc.result); !reflect.DeepEqual(got, tc.substring) {
			t.Errorf("SplitStringPieceUsingSubstr(%q, %q) = %q, want %q", tc.input, tc.delimiter, got, tc.substring)
		}
	}
}

func TestTrimWhitespaceASCII(t *testing.T) {
	for positions, want := range map[TrimPositions]string{
		TrimNone: "\t\r a \v", TrimLeading: "a \v", TrimTrailing: "\t\r a", TrimAll: "a",
	} {
		if got := TrimWhitespaceASCII("\t\r a \v", positions); got != want {
			t.Errorf("positions %d = %q, want %q", positions, got, want)
		}
	}
}
