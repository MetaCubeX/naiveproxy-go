package base

import "testing"

func TestCanonicalizeIP(t *testing.T) {
	for input, want := range map[string]string{
		"00100.0.0.1": "64.0.0.1", "192.0.2.1.": "192.0.2.1", "x.12": "", "1.2.3.4.5": "", "0xffffffff": "255.255.255.255",
		"0x100000000": "", "0009": "", "0x": "0.0.0.0", "::1": "[::1]", "::": "[::]", "0:0:2:0:0:0:0:4": "[0:0:2::4]",
		"::ffff:192.0.2.1": "[::ffff:c000:201]", "1:2:3:4:5:6:7:8": "[1:2:3:4:5:6:7:8]", "1:2:3:4:5:6:7:8::": "",
		"::::": "", "::abcde": "", "::ffff:1.2": "", "name.TEST": "name.test",
	} {
		got, _ := CanonicalizeHostSupportsBareIPV6(input)
		if got != want {
			t.Errorf("%q = %q, want %q", input, got, want)
		}
	}
}
func TestRegistry(t *testing.T) {
	for name, want := range map[string]string{
		"host.co.uk": "co.uk", "host.unknown": "unknown", "city.kawasaki.jp": "kawasaki.jp", "proxy.a.kawasaki.jp": "a.kawasaki.jp",
		"co.uk": "", "example.org.": "org.", "..example.com": "com", "a.blogspot.com": "com", "www.ck": "ck", "name": "", "...": "",
	} {
		if got, ok := GetCanonicalHostRegistry(name, true, false); !ok || got != want {
			t.Errorf("%q = %q, %v want %q, true", name, got, ok, want)
		}
	}
	if got, ok := GetCanonicalHostRegistry("a.blogspot.com", false, true); !ok || got != "blogspot.com" {
		t.Fatal(got, ok)
	}
	if _, ok := GetCanonicalHostRegistry("", false, true); ok {
		t.Fatal("the empty host should have no registry result")
	}
}
