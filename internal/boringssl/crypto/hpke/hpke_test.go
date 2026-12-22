package hpke

import (
	"encoding/hex"
	"fmt"
	"testing"
)

// RFC 9180, Appendix A.1.1 and A.2.1. ECH consumes sequence number one
// when an accepted HelloRetryRequest requests a second ClientHello.
func TestBaseSender(t *testing.T) {
	decode := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, v := range []struct {
		aead            *AEAD
		skEm, pkRm, enc string
		exporterSecret  string
		ciphertexts     [2]string
	}{
		{AES128GCM(),
			"52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
			"3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
			"37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
			"45ff1c2e220db587171952c0592d5f5ebe103f1561a2614e38f2ffd47e99e3f8",
			[2]string{
				"f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
				"af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
			}},
		{ChaCha20Poly1305(),
			"f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600",
			"4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
			"1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
			"a3b010d4994890e2c6968a36f64470d3c824c8f5029942feb11e7a74b2921922",
			[2]string{
				"1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
				"6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
			}},
	} {
		var ctx Context
		enc, err := ctx.setupSenderWithSeed(X25519HKDFSHA256(), HKDFSHA256(), v.aead, decode(v.pkRm), []byte("Ode on a Grecian Urn"), (*[32]byte)(decode(v.skEm)))
		if err != nil || hex.EncodeToString(enc) != v.enc {
			t.Fatalf("AEAD %d enc=%x: %v", v.aead.ID(), enc, err)
		}
		if hex.EncodeToString(ctx.exporterSecret) != v.exporterSecret {
			t.Fatalf("AEAD %d exporter secret mismatch", v.aead.ID())
		}
		msg := []byte("Beauty is truth, truth beauty")
		for i, want := range v.ciphertexts {
			out := make([]byte, len(msg)+ctx.MaxOverhead())
			n, err := ctx.Seal(out, msg, []byte(fmt.Sprintf("Count-%d", i)))
			if err != nil || n != len(out) || hex.EncodeToString(out) != want {
				t.Fatalf("AEAD %d seq=%d ct=%x: %v", v.aead.ID(), i, out, err)
			}
		}
	}
}

func TestSealBeforeSetup(t *testing.T) {
	var ctx Context
	if _, err := ctx.Seal(nil, nil, nil); err == nil {
		t.Fatal("uninitialized context accepted Seal")
	}
}
