package pki

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

func (t *trace) digests(data der.Input) {
	for _, md := range []*digest.MD{digest.SHA1(), digest.SHA224(), digest.SHA256(),
		digest.SHA384(), digest.SHA512(), digest.SHA512_256()} {
		var out [digest.MaxMDSize]byte
		var size int
		t.num(digest.Size(md))
		if !digest.Digest(data, out[:], &size, md) {
			panic("EVP_Digest")
		}
		t.dump(out[:size])
		var ctx digest.Context
		split := len(data) / 2
		if !ctx.Init(md) || !ctx.Update(data[:split]) ||
			!ctx.Update(data[split:]) || !ctx.Final(out[:], &size) {
			panic("EVP_DigestFinal")
		}
		t.dump(out[:size])
	}
}

func TestDigestReference(t *testing.T) {
	var cases []pkiCase
	for _, n := range []int{0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 255, 256, 1025} {
		cases = append(cases, pkiCase{'H', bytes.Repeat([]byte{byte(n)}, n)})
	}
	comparePKI(t, cases, "96e1e7d3f670ca36aa525111ca0229f8049ddbcd6548cf11a44120be9e582d1f")
}

func (t *trace) mtcEntry(data der.Input) {
	var hash TreeHash
	copy(hash[:], data)
	cert := CreateParsedCertificateFromBuffer(bytes.Clone(data[len(hash):]), ParseCertificateOptions{}, nil)
	t.flag(cert != nil)
	if cert == nil {
		return
	}
	anchor := NewMTCAnchor([]byte{1, 2, 3}, EcdsaSha256, nil,
		[]LogTrustedSubtrees{{1, []TrustedSubtree{{Subtree{0, 1}, hash}}}})
	t.flag(verifyMTC(cert, anchor, &SimplePathBuilderDelegate{2048, Strong}))
}

func TestMTCEntryReference(t *testing.T) {
	// A single-leaf subtree has no proof nodes. Build the committed entry
	// independently from the DER components, before parsing the certificate.
	issuer := seq(rdn(attr(kTypeCommonNameOid, 12, "Issuer")))
	subject := seq(rdn(attr(kTypeCommonNameOid, 12, "Target")))
	validity := seq(tlv(23, "240101000000Z") + tlv(23, "300101000000Z"))
	algorithm := seq(oid(kOidAlgMtcProofDraftPlants04))
	serial := tlv(2, "\x01\x00\x00\x00\x00\x00\x00")
	spki := fixtureSPKI(1)
	keyAlg := seq(oid("\x2a\x86\x48\xce\x3d\x02\x01") + oid("\x2a\x86\x48\xce\x3d\x03\x01\x07"))
	spkiHash := sha256.Sum256([]byte(spki))
	var cases []pkiCase
	for _, version := range []string{"", tlv(0xa0, tlv(2, "\x02"))} {
		var afterSPKI string
		if version != "" {
			afterSPKI = tlv(0xa3, seq(fixtureLeaf))
		}
		tbs := seq(version + serial + algorithm + issuer + validity + subject + spki + afterSPKI)
		for _, extension := range []string{"", "opaque", strings.Repeat("A", 256)} {
			extensions := string([]byte{byte(len(extension) >> 8), byte(len(extension))}) + extension
			entry := "\x00" + extensions + "\x00\x01" + version + issuer + validity + subject +
				keyAlg + tlv(4, string(spkiHash[:])) + afterSPKI
			hash := sha256.Sum256([]byte(entry))
			proof := extensions + strings.Repeat("\x00", 11) + "\x01\x00\x00\x00\x00"
			cert := seq(tbs + algorithm + tlv(3, "\x00"+proof))
			good := pkiCase{'J', der.Input(string(hash[:]) + cert)}
			if got := good.run(); got != "1;1;" {
				t.Fatalf("valid MTC entry did not verify: %s", got)
			}
			cases = append(cases, good)
			for _, at := range []int{0, len(hash) + strings.Index(cert, "Target"),
				len(hash) + strings.Index(cert, spki) + len(spki) - 1, len(good.data) - 5} {
				bad := pkiCase{'J', bytes.Clone(good.data)}
				bad.data[at] ^= 1
				if got := bad.run(); got != "1;0;" {
					t.Fatalf("MTC mutation at offset %d: %s", at, got)
				}
				cases = append(cases, bad)
			}
		}
	}
	comparePKI(t, cases, "1954c1383192cf5926faafc284c1e23a9185ff1c452c7ef32579dacce31ffe6f")
}

func TestDigestVerifyFinalPreservesContext(t *testing.T) {
	var key *evp.PKey
	var ctx evp.MDContext
	if !ParsePublicKey(der.Input(fixtureSPKI(1)), &key) ||
		!ctx.DigestVerifyInit(nil, digest.SHA256(), key) {
		t.Fatal("initializing ECDSA verification")
	}
	sig := []byte(fixtureSign("complete", 1))
	if !ctx.DigestVerifyUpdate([]byte("comp")) || ctx.DigestVerifyFinal(sig) {
		t.Fatal("partial message verified")
	}
	if !ctx.DigestVerifyUpdate([]byte("lete")) || !ctx.DigestVerifyFinal(sig) || !ctx.DigestVerifyFinal(sig) {
		t.Fatal("EVP_DigestVerifyFinal consumed the input")
	}
}
