package ssl

import (
	"bytes"
	"testing"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func TestVersionRange(t *testing.T) {
	var cfg *Config
	if cfg.SetMinProtoVersion(0) == nil || cfg.SetMaxProtoVersion(0) == nil {
		t.Fatal("set a version after shedding the config")
	}
	cfg = &Config{MinVersion: TLS13, MaxVersion: TLS12}
	if cfg.SetMinProtoVersion(0) != nil || cfg.SetMaxProtoVersion(0) != nil ||
		cfg.MinVersion != TLS12 || cfg.MaxVersion != TLS13 {
		t.Fatal("failed to restore the default bounds")
	}
	for _, quic := range []bool{false, true} {
		for _, min := range []uint16{TLS12, TLS13, 0xffff} {
			for _, max := range []uint16{TLS12, TLS13, 0xffff} {
				c := testClientConnection(&testOptions{}, nil, nil)
				if quic {
					c.quicMethod = &quicTestCallbacks{}
				}
				h := c.hs
				h.config.MinVersion, h.config.MaxVersion = min, max
				h.minVersion, h.maxVersion = 1, 2
				lo, hi := min, max
				if quic {
					lo = TLS13
				}
				var want error
				switch {
				case min == 0xffff || max == 0xffff:
					want = ERR_R_INTERNAL_ERROR
				case lo > hi:
					want = SSL_R_NO_SUPPORTED_VERSIONS_ENABLED
				}
				if want != nil {
					lo, hi = 1, 2
					if err := c.doHandshake(); err != want || c.doHandshake() != want {
						t.Fatalf("quic=%v bounds=%x..%x handshake: %v, want %v", quic, min, max, err, want)
					}
				}
				if err := h.getVersionRange(); err != want || h.minVersion != lo || h.maxVersion != hi {
					t.Fatalf("quic=%v bounds=%x..%x: %x..%x %v, want %x..%x %v",
						quic, min, max, h.minVersion, h.maxVersion, err, lo, hi, want)
				}
			}
		}
	}
}

func TestVersionOptions(t *testing.T) {
	c := testClientConnection(&testOptions{LegacyServerConnect: true}, nil, nil)
	h := c.hs
	c.SetOptions(SSL_OP_NO_TLSv1_2)
	if err := h.getVersionRange(); err != nil || h.minVersion != TLS13 || h.maxVersion != TLS13 {
		t.Fatal("disabled TLS 1.2", err, h.minVersion, h.maxVersion)
	}
	c.SetOptions(SSL_OP_NO_TLSv1_3)
	if err := h.getVersionRange(); err != SSL_R_NO_SUPPORTED_VERSIONS_ENABLED {
		t.Fatal("disabled both versions", err)
	}
	c.ClearOptions(SSL_OP_NO_TLSv1_2)
	if err := h.getVersionRange(); err != nil || h.minVersion != TLS12 || h.maxVersion != TLS12 {
		t.Fatal("disabled TLS 1.3", err, h.minVersion, h.maxVersion)
	}
	c.quicMethod = &quicTestCallbacks{}
	if err := h.getVersionRange(); err != SSL_R_NO_SUPPORTED_VERSIONS_ENABLED {
		t.Fatal("QUIC with TLS 1.3 disabled", err)
	}
	if got := c.ClearOptions(SSL_OP_NO_TLSv1_3); got != SSL_OP_ALL {
		t.Fatalf("unrelated options changed: %#x", got)
	}
}

func TestVerifySignatureAlgorithms(t *testing.T) {
	h := extHandshake(TLS13)
	defaults := []byte{4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1, 2, 1}
	check := func(want []byte) {
		t.Helper()
		var out bs.CBB
		if !out.Init(0) || !h.addVerifySigAlgs(&out) || !bytes.Equal(out.Data(), want) {
			t.Fatalf("signature algorithms: got %x, want %x", out.Data(), want)
		}
	}
	check(defaults)
	if err := h.config.SetVerifyAlgorithmPrefs([]uint16{SignMLDSA65, SignECDSAP256SHA256}); err != nil {
		t.Fatal(err)
	}
	check([]byte{9, 5, 4, 3})
	if err := h.config.SetVerifyAlgorithmPrefs(nil); err != nil {
		t.Fatal(err)
	}
	check(defaults)
}
