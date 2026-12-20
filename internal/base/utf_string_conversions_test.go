package base

import "testing"

func TestUTFConversion(t *testing.T) {
	var output16 []uint16
	var output8 []byte
	for _, tc := range []struct {
		input, want string
		success     bool
	}{
		{"A\u0080\u07ff\u0800\U00010000\U0010ffff", "A\u0080\u07ff\u0800\U00010000\U0010ffff", true},
		{"x\xf0\x90\x80y", "x\ufffdy", false},
		{"\xf4\x90\x80\x80", "\ufffd\ufffd\ufffd\ufffd", false},
		{"\xed\xa0\x80", "\ufffd\ufffd\ufffd", false},
		{"ok", "ok", true},
		{"", "", true},
	} {
		if ok := UTF8ToUTF16Into(tc.input, &output16); ok != tc.success {
			t.Errorf("UTF8ToUTF16Into(%q) = %v, want %v", tc.input, ok, tc.success)
		}
		if !utf16ToUTF8(output16, &output8) || string(output8) != tc.want {
			t.Errorf("round trip of %q = %q, want %q", tc.input, output8, tc.want)
		}
	}
	if utf16ToUTF8([]uint16{0xd800, 'A', 0xdc00}, &output8) || string(output8) != "\ufffdA\ufffd" {
		t.Errorf("unpaired surrogates = %q", output8)
	}
}
