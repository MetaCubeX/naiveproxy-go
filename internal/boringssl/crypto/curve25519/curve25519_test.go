package curve25519

import (
	"encoding/hex"
	"testing"
)

func TestX25519RFC7748(t *testing.T) {
	decode := func(text string) [32]byte {
		data, err := hex.DecodeString(text)
		if err != nil || len(data) != 32 {
			t.Fatal("bad X25519 test vector")
		}
		return [32]byte(data)
	}
	priv := decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	pub := decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	peer := decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
	want := decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
	var out [32]byte
	if err := PublicFromPrivate(&out, &priv); err != nil || out != pub {
		t.Fatal("wrong public key")
	}
	if !X25519(&out, &priv, &peer) || out != want {
		t.Fatal("wrong shared secret")
	}
	peer = [32]byte{}
	if X25519(&out, &priv, &peer) || out != [32]byte{} {
		t.Fatal("accepted all-zero shared secret")
	}
}

func TestX25519KeyPair(t *testing.T) {
	var public, private, check [32]byte
	if err := KeyPair(&public, &private); err != nil {
		t.Fatal(err)
	}
	if private[0]&7 != 7 || private[31]&192 != 128 {
		t.Fatal("key pair did not preserve BoringSSL's inverted clamping bits")
	}
	private[0] &= 248
	private[31] &= 127
	private[31] |= 64
	if err := PublicFromPrivate(&check, &private); err != nil || public != check {
		t.Fatal("discarded bits changed the public key")
	}
}
