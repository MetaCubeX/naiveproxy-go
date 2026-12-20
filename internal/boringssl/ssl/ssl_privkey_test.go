package ssl

import (
	"bytes"
	"crypto/elliptic"
	"testing"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
)

// Only the SPKI and the fields preceding it are inspected by the TLS leaf
// parser. The chain verifier is a separate consumer of the original DER.
func ed25519SPKI(n int, pad byte, params ...byte) []byte {
	oid := []byte{6, 3, 0x2b, 0x65, 0x70}
	alg := joined([]byte{0x30, byte(len(oid) + len(params))}, oid, params)
	key := joined([]byte{3, byte(n + 1), pad}, bytes.Repeat([]byte{0xd0}, n))
	return joined([]byte{0x30, byte(len(alg) + len(key))}, alg, key)
}
func leafWithSPKI(spki []byte) []byte {
	fields := []byte{2, 1, 1, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0}
	n := len(fields) + len(spki)
	return joined([]byte{0x30, byte(n + 2), 0x30, byte(n)}, fields, spki)
}

func TestEd25519PeerKey(t *testing.T) {
	valid := ed25519SPKI(32, 0)
	pub := parsePeerSubjectPublicKeyInfo(valid)
	if pub == nil || pub.ID() != evp.KeyEd25519 || pub.Ed25519 == nil || pub.Size() != 64 || pub.Bits() != 253 {
		t.Fatal("missing Ed25519 peer key")
	}
	expected := bytes.Clone(valid)
	valid[len(valid)-1] = 0
	var out bs.CBB
	var encoded []byte
	if !out.Init(64) || !evp.MarshalPublicKey(&out, pub) || !out.FinishArray(&encoded) || !bytes.Equal(encoded, expected) {
		t.Fatal("SPKI round trip")
	}
	for _, bad := range [][]byte{ed25519SPKI(0, 0), ed25519SPKI(31, 0), ed25519SPKI(33, 0), ed25519SPKI(32, 1), ed25519SPKI(32, 0, 5, 0)} {
		if parsePeerSubjectPublicKeyInfo(bad) != nil {
			t.Fatalf("accepted %x", bad)
		}
	}
	// TLS can parse this SPKI while PKI's list and Naive's signature
	// preferences exclude it.
	var issuer *evp.PKey
	if pki.ParsePublicKey(expected, &issuer) {
		t.Fatal("changed issuer algorithm policy")
	}
	h := extHandshake(TLS12)
	h.peerPubKey = pub
	h.newCipher = GetCipherByValue(0xc02b)
	if h.checkLeafCertificate() != nil {
		t.Fatal("TLS 1.2 ECDSA authentication mask excludes Ed25519")
	}
	h.newCipher = GetCipherByValue(0xc02f)
	if h.checkLeafCertificate() != SSL_R_WRONG_CERTIFICATE_TYPE {
		t.Fatal("matched RSA cipher with Ed25519 leaf")
	}
	expectAlert(t, h.checkPeerSigAlg(new(byte), 0x0807), SSL_AD_ILLEGAL_PARAMETER)
}

func TestECLeafUsesKeyConversionForm(t *testing.T) {
	p := elliptic.P256().Params()
	point := elliptic.MarshalCompressed(elliptic.P256(), p.Gx, p.Gy)
	alg := []byte{0x30, 19, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7}
	spki := joined([]byte{0x30, 57}, alg, []byte{3, 34, 0}, point)
	key := parsePeerSubjectPublicKeyInfo(spki)
	if key == nil || key.EC == nil || key.EC.ConvForm != ec.PointConversionUncompressed {
		t.Fatal("EC_KEY_oct2key changed conv_form")
	}
	h := extHandshake(TLS12)
	h.peerPubKey = key
	h.newCipher = GetCipherByValue(0xc02b)
	h.newSession.certs = [][]byte{leafWithSPKI(spki)}
	if h.checkLeafCertificate() != nil {
		t.Fatal("leaf check read the wire encoding instead of EC_KEY_get_conv_form")
	}
	key.EC.ConvForm = ec.PointConversionCompressed
	if h.checkLeafCertificate() != SSL_R_BAD_ECC_CERT {
		t.Fatal("unexpected conversion form")
	}
}

func TestServerSignatureAlgorithms(t *testing.T) {
	// ssl_pkey_supports_algorithm checks the modulus size before initializing
	// EVP. A SHA-256 PSS signature with digest-sized salt requires 66 bytes.
	for _, n := range []int{65, 66} {
		spki := joined([]byte{0x30, byte(27 + n), 0x30, 13, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5, 0,
			3, byte(10 + n), 0, 0x30, byte(7 + n), 2, byte(n)}, bytes.Repeat([]byte{0x7f}, n), []byte{2, 3, 1, 0, 1})
		key := parsePeerSubjectPublicKeyInfo(spki)
		if key == nil || key.ID() != evp.KeyRSA {
			t.Fatal("invalid RSA fixture")
		}
		for _, version := range []uint16{TLS12, TLS13} {
			h := extHandshake(version)
			h.peerPubKey = key
			var ctx evp.MDContext
			if setupCtx(version, &ctx, key, SignRSAPSSRSAESHA256) != (n >= 66) ||
				setupCtx(version, &ctx, key, SignRSAPKCS1SHA256) != (version == TLS12) {
				t.Fatalf("version %#x, size %d", version, n)
			}
			// Legacy client-only and internal MD5-SHA1 schemes must not be
			// accepted in a ServerKeyExchange or CertificateVerify.
			for _, id := range []uint16{0x0420, 0xff01} {
				expectAlert(t, h.checkPeerSigAlg(new(byte), id), SSL_AD_ILLEGAL_PARAMETER)
			}
		}
	}
	var leaf bs.CBS
	leaf.Init(testCertificate(t))
	key, err := certParsePubkey(leaf)
	if err != nil || key == nil || key.ID() != evp.KeyEC || key.EC.Group != &ec.P256 {
		t.Fatal("invalid EC fixture")
	}
	if !pkeySupportsAlgorithm(TLS12, key, SignECDSAP384SHA384) ||
		pkeySupportsAlgorithm(TLS13, key, SignECDSAP384SHA384) ||
		!pkeySupportsAlgorithm(TLS13, key, SignECDSAP256SHA256) {
		t.Fatal("ECDSA signature scheme curve restriction")
	}
}
