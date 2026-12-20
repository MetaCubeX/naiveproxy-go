package http2

import "testing"

func TestAltSvcIntegerLimits(t *testing.T) {
	for _, input := range []string{
		"h2=\":65536\"", "h2=\":0\"", "h2=\":4\"; ma=4294967296",
		"h2=\":4\"; v=\"0\"", "h2=\":4\"; v=\"65536\"",
		"hq=\":4\"; quic=100000000", "hq=\":4\"; quic=01",
		"h2%=\":4\"", "h2%2=\":4\"", "h2%xx=\":4\"",
	} {
		if _, ok := ParseAltSvcHeaderFieldValue(input); ok {
			t.Fatalf("accepted %q", input)
		}
	}
	const valid = "h2=\":65535\"; ma=4294967295; v=\"65535\",hq=\":443\"; quic=ffffffff"
	list, ok := ParseAltSvcHeaderFieldValue(valid)
	if !ok || SerializeAltSvcHeaderFieldValue(list) != valid {
		t.Fatalf("did not round trip %q", valid)
	}
}

func TestAltSvcOutputOnParseError(t *testing.T) {
	const prefix = "h2=\":443\",hq=\":8443\"; quic=ff"
	for _, bad := range []string{"=\"a:1\"", "h%", "h2=\"[::1\"", "h2=\":65536\"", "hq=\":8\"; quic=ffx", "h2=\":9\"; v=\"3,\""} {
		out, ok := ParseAltSvcHeaderFieldValue(prefix + "," + bad)
		if ok || SerializeAltSvcHeaderFieldValue(out) != prefix {
			t.Errorf("bad entry %q: got %v, %v", bad, out, ok)
		}
	}
	if got, ok := parsePositiveInteger16("65536"); ok || got != 65530 {
		t.Errorf("addition overflow: %d, %t", got, ok)
	}
	if got, ok := parsePositiveInteger32("42949672960"); ok || got != 4294967290 {
		t.Errorf("addition overflow: %d, %t", got, ok)
	}
	if got, ok := parsePositiveInteger16("99999"); ok || got != 9999 {
		t.Errorf("multiplication overflow: %d, %t", got, ok)
	}
	if got, ok := percentDecode("h%32%"); ok || got != "h2" {
		t.Errorf("percent escape: %q, %t", got, ok)
	}
	if got, _, ok := parseAltAuthority("[::1"); ok || got != "[::1" {
		t.Errorf("missing bracket: %q, %t", got, ok)
	}
	if got, ok := hexDecodeToUInt32("AF!"); ok || got != 0xaf {
		t.Errorf("bad hex: %d, %t", got, ok)
	}
}
