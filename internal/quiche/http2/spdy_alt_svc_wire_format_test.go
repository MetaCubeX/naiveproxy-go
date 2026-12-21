package http2

import (
	"strings"
	"testing"
)

func TestAltSvcIntegerLimits(t *testing.T) {
	var list []AlternativeService
	for _, input := range []string{
		"h2=\":65536\"", "h2=\":0\"", "h2=\":4\"; ma=4294967296",
		"h2=\":4\"; v=\"0\"", "h2=\":4\"; v=\"65536\"",
		"hq=\":4\"; quic=100000000", "hq=\":4\"; quic=01",
		"h2%=\":4\"", "h2%2=\":4\"", "h2%xx=\":4\"",
	} {
		if ParseAltSvcHeaderFieldValue(input, &list) {
			t.Fatalf("accepted %q", input)
		}
	}
	const valid = "h2=\":65535\"; ma=4294967295; v=\"65535\",hq=\":443\"; quic=ffffffff"
	if !ParseAltSvcHeaderFieldValue(valid, &list) || SerializeAltSvcHeaderFieldValue(list) != valid {
		t.Fatalf("did not round trip %q", valid)
	}
}

func TestAltSvcOutputOnParseError(t *testing.T) {
	const prefix = "h2=\":443\",hq=\":8443\"; quic=ff"
	var out []AlternativeService
	if !ParseAltSvcHeaderFieldValue(prefix, &out) || ParseAltSvcHeaderFieldValue("", &out) || SerializeAltSvcHeaderFieldValue(out) != prefix {
		t.Fatalf("empty field changed entries: %v", out)
	}
	if !ParseAltSvcHeaderFieldValue("clear", &out) || len(out) != 0 {
		t.Fatalf("clear left entries: %v", out)
	}
	for _, bad := range []string{"=\"a:1\"", "h%", "h2=\"[::1\"", "h2=\":65536\"", "hq=\":8\"; quic=ffx", "h2=\":9\"; v=\"3,\""} {
		ok := ParseAltSvcHeaderFieldValue(prefix+","+bad, &out)
		if ok || SerializeAltSvcHeaderFieldValue(out) != prefix {
			t.Errorf("bad entry %q: got %v, %v", bad, out, ok)
		}
	}
	var port uint16
	var number uint32
	if parsePositiveInteger16("65536", &port) || port != 65530 {
		t.Errorf("addition overflow: %d", port)
	}
	if parsePositiveInteger32("42949672960", &number) || number != 4294967290 {
		t.Errorf("addition overflow: %d", number)
	}
	if parsePositiveInteger16("99999", &port) || port != 9999 {
		t.Errorf("multiplication overflow: %d", port)
	}
	var result strings.Builder
	if percentDecode("h%32%", &result) || result.String() != "h2" {
		t.Errorf("percent escape: %q", result.String())
	}
	port = 443
	if parseAltAuthority("[::1", &result, &port) || result.String() != "[::1" || port != 443 {
		t.Errorf("missing bracket: %q, port %d", result.String(), port)
	}
	if hexDecodeToUInt32("AF!", &number) || number != 0xaf {
		t.Errorf("bad hex: %d", number)
	}
	if hexDecodeToUInt32("100000000", &number) || number != 0xaf {
		t.Errorf("oversized hex modified output: %d", number)
	}
}
