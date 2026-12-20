package base

import "testing"

func TestVersion(t *testing.T) {
	for _, input := range []string{"", ".", ".1", "1.", "1..2", "00", "01.0", "+1", "1.+2", "-0", "1. 2", "1.2 ", "4294967296", "1.4294967296"} {
		if v := NewVersion(input); v.IsValid() {
			t.Errorf("NewVersion(%q) = %v", input, v)
		}
	}
	if v := NewVersion("0.01.4294967295"); !v.IsValid() || len(v) != 3 || v[0] != 0 || v[1] != 1 || v[2] != 4294967295 {
		t.Fatal(v)
	}
}

func TestVersionCompareTo(t *testing.T) {
	for _, tc := range []struct {
		left, right string
		want        int
	}{
		{"154.0.8037.49", "154.0.8037.49", 0},
		{"154.0.0.0", "154", 0},
		{"154.0.8037.49", "154", 1},
		{"154.0.8037.49", "154.0.8037.50", -1},
		{"154.1", "154.0.4294967295", 1},
	} {
		a, b := NewVersion(tc.left), NewVersion(tc.right)
		if a.CompareTo(b) != tc.want || b.CompareTo(a) != -tc.want {
			t.Errorf("CompareTo(%s, %s) = %d, want %d", tc.left, tc.right, a.CompareTo(b), tc.want)
		}
	}
}
