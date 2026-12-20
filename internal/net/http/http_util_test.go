package http

import "testing"

func TestNameValuePairsRetainRawValues(t *testing.T) {
	it := newNameValuePairsIterator(`a="a,b", b="x\"y", c="", d="missing`, ',')
	for i, tt := range []struct {
		name, raw, value string
		quoted           bool
	}{
		{"a", `"a,b"`, "a,b", true},
		{"b", `"x\"y"`, `x"y`, true},
		{"c", `""`, "", true},
		{"d", "missing", "missing", false},
	} {
		if !it.getNext() || it.name != tt.name || it.rawValue != tt.raw || it.value() != tt.value || it.valueIsQuoted != tt.quoted {
			t.Fatalf("parameter %d: %#v", i, it)
		}
	}
	if it.getNext() || !it.valid || it.valueIsQuoted || it.rawValue != "" || it.unquotedValue != "" || it.name != "" {
		t.Fatalf("uncleared iterator: %#v", it)
	}
	for _, invalid := range []string{"bare", "=name", "name=", `a"b=c`} {
		it := newNameValuePairsIterator(invalid, ',')
		if it.getNext() || it.valid || it.name != "" || it.value() != "" {
			t.Fatalf("accepted %q", invalid)
		}
	}
}

func TestValuesIteratorSingleByteDelimiter(t *testing.T) {
	it := newValuesIterator("a\xff\xff\xc3b", 0xff, false)
	for i, want := range []string{"a", "", "\xc3b"} {
		if !it.getNext() || it.value() != want {
			t.Fatalf("value %d: %q", i, it.value())
		}
	}
	if it.getNext() {
		t.Fatal("extra value")
	}
}

func TestAssembleRawHeadersContinuation(t *testing.T) {
	const raw = "junkHTTP/1.1 200 OK\r\nx: a\r\n \t\r\n\tb\n\ninvalid\n line\ny\x00: v\r\n"
	if got, want := assembleRawHeaders(raw), "HTTP/1.1 200 OK\x00x: a  b\x00invalid\x00 line\x00y: v\x00\x00"; got != want {
		t.Fatalf("%q, want %q", got, want)
	}
}
