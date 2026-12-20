package cert

import (
	"bytes"
	"testing"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

func TestGetPublicKeyInfo(t *testing.T) {
	_, raw := testCertificate(t, "proxy")
	if bits, typ := getPublicKeyInfo(raw); bits != 256 || typ != publicKeyTypeECDSA {
		t.Fatalf("EC key: %d bits, type %d", bits, typ)
	}
	// For the other SPKIs only the fields skipped by SeekToSPKI are needed.
	for _, tc := range []struct {
		oid  string
		n    int
		bits int
	}{
		{"\x2b\x65\x70", 32, 253},
		{"\x2b\x65\x70", 31, 0},
		{"\x60\x86\x48\x01\x65\x03\x04\x03\x11", 1312, 1312 * 8},
		{"\x60\x86\x48\x01\x65\x03\x04\x03\x12", 1952, 1952 * 8},
		{"\x60\x86\x48\x01\x65\x03\x04\x03\x13", 2592, 2592 * 8},
	} {
		var out, cert, tbs, spki, alg, key bs.CBB
		var buf []byte
		if !out.Init(0) || !out.AddASN1(&cert, bs.Sequence) || !cert.AddASN1(&tbs, bs.Sequence) ||
			!tbs.AddBytes([]byte{2, 1, 1, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0}) ||
			!tbs.AddASN1(&spki, bs.Sequence) || !spki.AddASN1(&alg, bs.Sequence) ||
			!alg.AddASN1Element(bs.Object, []byte(tc.oid)) || !spki.AddASN1(&key, bs.BitString) ||
			!key.AddU8(0) || !key.AddBytes(bytes.Repeat([]byte{0xa5}, tc.n)) || !out.FinishArray(&buf) {
			t.Fatal("failed to build SPKI fixture")
		}
		if bits, typ := getPublicKeyInfo(buf); bits != tc.bits || typ != publicKeyTypeUnknown {
			t.Fatalf("OID %x size %d: %d bits, type %d", tc.oid, tc.n, bits, typ)
		}
		if tc.bits == 253 {
			var elem der.Input
			var parsed *evp.PKey
			if !extractSPKIFromDERCert(buf, &elem) || pki.ParsePublicKey(elem, &parsed) {
				t.Fatal("Ed25519 is excluded from the issuer key list")
			}
			trailing := append(bytes.Clone(elem), 0)
			var cbs bs.CBS
			cbs.Init(trailing)
			if evp.ParsePublicKey(&cbs) == nil || cbs.Len() != 1 || publicKeyFromBytes(trailing) != nil {
				t.Fatal("only the Chromium wrapper requires an exact SPKI")
			}
		}
	}
}
