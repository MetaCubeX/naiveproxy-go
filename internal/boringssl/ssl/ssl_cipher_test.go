package ssl

import (
	"bytes"
	"reflect"
	"testing"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func (list *cipherPreferenceList) ids() []uint16 {
	var ids []uint16
	for _, cipher := range list.ciphers {
		ids = append(ids, cipher.ProtocolID())
	}
	return ids
}

func clientCipherIDs(hasAES, requireECDHE bool) []uint16 {
	rule := "ALL:!aPSK:!ECDSA+SHA1:!3DES"
	if requireECDHE {
		rule += ":!kRSA"
	}
	var legacy, tls13 cipherPreferenceList
	if createCipherList(&legacy, rule, hasAES, true) != nil || !createDefaultTLS13CipherList(&tls13, hasAES) {
		panic("invalid cipher list")
	}
	return append(tls13.ids(), legacy.ids()...)
}

func TestCipherRuleString(t *testing.T) {
	for _, tc := range []struct {
		rules string
		want  []uint16
	}{
		{"ALL:!aPSK:!ECDSA+SHA1:!3DES", []uint16{
			0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}},
		{"DEFAULT:!aPSK:!ECDSA+SHA1:!3DES:!kRSA", []uint16{
			0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014}},
		{"ECDHE+AESGCM:+AES128", []uint16{0xc02c, 0xc030, 0xc02b, 0xc02f}},
		{"ECDHE+AESGCM:-AES256:AES256+ECDSA", []uint16{0xc02b, 0xc02f, 0xc02c, 0xc00a}},
		{"ECDHE+AESGCM:!AES256:AES256+ECDSA", []uint16{0xc02b, 0xc02f}},
		{"AES128-SHA:3DES:TLS_RSA_WITH_AES_256_CBC_SHA:@STRENGTH", []uint16{0x0035, 0x002f, 0x000a}},
		{"AES128-SHA:AES128-SHA", []uint16{0x002f}},
		{"ALL:UNKNOWN", nil},
		{"ALL:AES128+", nil},
		{"ALL,!aPSK", nil},
		{"ALL:!ALL", nil},
		{"[AES128-SHA|AES256-SHA", nil},
		{"[AES128-SHA|AES256-SHA]:!kRSA", nil},
	} {
		var got cipherPreferenceList
		ok := createCipherList(&got, tc.rules, true, true) == nil
		if ok != (tc.want != nil) || ok && !reflect.DeepEqual(got.ids(), tc.want) {
			t.Errorf("%q: %04x, ok=%v, want %04x", tc.rules, got.ids(), ok, tc.want)
		}
	}
	var grouped cipherPreferenceList
	ok := createCipherList(&grouped, "[AES128-SHA|AES256-SHA]:ECDHE-RSA-AES128-GCM-SHA256", true, true) == nil
	if !ok || !reflect.DeepEqual(grouped.inGroupFlags, []bool{true, false, false}) {
		t.Fatalf("group flags %v", grouped.inGroupFlags)
	}
	var permissive cipherPreferenceList
	ok = createCipherList(&permissive, "UNKNOWN, AES128-SHA;AES256-SHA", true, false) == nil
	if !ok || !reflect.DeepEqual(permissive.ids(), []uint16{0x002f, 0x0035}) {
		t.Fatalf("non-strict command %+v", permissive)
	}
}

func TestCipherCatalogAndClientOrder(t *testing.T) {
	if len(ciphers) != 25 {
		t.Fatal("incomplete cipher catalog")
	}
	for i := range ciphers {
		c := &ciphers[i]
		if i > 0 && c.ProtocolID() <= ciphers[i-1].ProtocolID() || c != GetCipherByValue(c.ProtocolID()) {
			t.Fatalf("invalid catalog at index %d", i)
		}
	}
	for _, aes := range []bool{false, true} {
		for _, ecdhe := range []bool{false, true} {
			ids := clientCipherIDs(aes, ecdhe)
			if len(ids) != 15 && !ecdhe || len(ids) != 11 && ecdhe {
				t.Fatalf("unexpected client ciphers %04x", ids)
			}
			if aes && ids[0] != 0x1301 || !aes && ids[0] != 0x1303 {
				t.Fatal("AES hardware priority")
			}
			for _, id := range ids {
				c := GetCipherByValue(id)
				if c.algorithmAuth == aPSK || c.isDeprecated() || c.algorithmAuth == aECDSA && c.algorithmMAC == macSHA1 || ecdhe && c.algorithmMKey == kRSA {
					t.Fatalf("disallowed cipher %04x", id)
				}
			}
		}
	}
}

func TestCipherPreferenceIDsCopyFlags(t *testing.T) {
	var list cipherPreferenceList
	if createCipherList(nil, "DEFAULT", true, true) == nil {
		t.Fatal("nil preference list")
	}
	flags := []bool{true, false}
	if !list.initIDs([]uint16{0x1301, 0x1302}, flags) {
		t.Fatal("cannot initialize list")
	}
	flags[0] = false
	if !list.inGroupFlags[0] {
		t.Fatal("preference flags alias input")
	}
}

func TestCipherRuleReasons(t *testing.T) {
	for _, tc := range []struct {
		rules string
		want  Reason
	}{
		{"[+AES128-SHA]", SSL_R_UNEXPECTED_OPERATOR_IN_GROUP},
		{"[AES128-SHA]:!kRSA", SSL_R_MIXED_SPECIAL_OPERATOR_WITH_GROUPS},
		{"ALL:UNKNOWN", SSL_R_INVALID_COMMAND},
		{"[AES128-SHA", SSL_R_INVALID_COMMAND},
		{"@INVALID", SSL_R_INVALID_COMMAND},
		{"ALL:!ALL", SSL_R_NO_CIPHER_MATCH},
	} {
		var list cipherPreferenceList
		if err := createCipherList(&list, "AES128-SHA", true, true); err != nil {
			t.Fatal(err)
		}
		if err := createCipherList(&list, tc.rules, true, true); err != tc.want {
			t.Fatalf("rules %q: got %v, want %v", tc.rules, err, tc.want)
		}
		// Only a well-formed but empty list replaces the previous selection.
		if (len(list.ciphers) == 0) != (tc.want == SSL_R_NO_CIPHER_MATCH) {
			t.Fatalf("rules %q: retained %x", tc.rules, list.ids())
		}
	}
}

func TestClientCipherListContextFallback(t *testing.T) {
	const (
		aes128 = "ECDHE-RSA-AES128-GCM-SHA256"
		aes256 = "ECDHE-RSA-AES256-GCM-SHA384"
	)
	ctx, err := NewContext(false)
	if err != nil || !ctx.SetStrictCipherList(aes128) {
		t.Fatal("failed to set context ciphers", err)
	}
	c, cfg, err := NewSSL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c.hs.minVersion, c.hs.maxVersion = TLS12, TLS12
	check := func(want []byte) {
		t.Helper()
		var out bs.CBB
		if !out.Init(8) {
			t.Fatal("CBB_init")
		}
		ok := c.hs.writeClientCipherList(&out, clientHelloUnencrypted)
		if ok != (want != nil) || ok && !bytes.Equal(out.Data(), want) {
			t.Fatalf("ClientHello ciphers = %x, ok=%t, want %x", out.Data(), ok, want)
		}
	}
	check([]byte{0, 2, 0xc0, 0x2f})
	if !ctx.SetStrictCipherList(aes256) {
		t.Fatal("failed to update context")
	}
	check([]byte{0, 2, 0xc0, 0x30})
	if !cfg.SetStrictCipherList(aes128) || !ctx.SetStrictCipherList("ECDHE-RSA-CHACHA20-POLY1305") {
		t.Fatal("failed to set connection ciphers or update context")
	}
	check([]byte{0, 2, 0xc0, 0x2f})
	if cfg.SetStrictCipherList("ALL:!ALL") {
		t.Fatal("empty cipher list accepted")
	}
	if err := c.hs.addClientHello(); err != SSL_R_NO_CIPHERS_AVAILABLE {
		t.Fatalf("empty TLS 1.2 cipher list: got %v, want SSL_R_NO_CIPHERS_AVAILABLE", err)
	}
	check(nil)
}
