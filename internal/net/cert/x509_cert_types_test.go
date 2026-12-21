package cert

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
)

func principalAttribute(oid, tag byte, value string) string {
	return string([]byte{0x31, byte(9 + len(value)), 0x30, byte(7 + len(value)), 6, 3, 0x55, 4, oid, tag, byte(len(value))}) + value
}
func principalName(rdns ...string) []byte {
	s := strings.Join(rdns, "")
	if len(s) > 127 {
		return append([]byte{0x30, 0x81, byte(len(s))}, s...)
	}
	return append([]byte{0x30, byte(len(s))}, s...)
}

func TestCloneWithDifferentIntermediates(t *testing.T) {
	roots := compiledRoots(t)
	cert := createFromBuffer(roots[0], roots[1:2])
	if cert == nil || cert.SignatureAlgorithm == nil || len(cert.SerialNumber) == 0 {
		t.Fatal("unusable test certificate")
	}
	if cert.cloneWithDifferentIntermediates(roots[1:2]) != cert {
		t.Fatal("same buffer should retain the original certificate")
	}
	for _, principal := range []*CertPrincipal{&cert.Subject, &cert.Issuer} {
		principal.OrganizationNames = []string{"org"}
		principal.OrganizationUnitNames = []string{"unit"}
	}
	copyOfIssuer := bytes.Clone(roots[1])
	other := cert.cloneWithDifferentIntermediates([][]byte{copyOfIssuer})
	if other == cert || &other.CertBuffers[0][0] != &cert.CertBuffers[0][0] ||
		&other.CertBuffers[1][0] != &copyOfIssuer[0] || &other.SerialNumber[0] != &cert.SerialNumber[0] {
		t.Fatal("replacement must retain the original leaf DER and its serial number view")
	}
	if other.SignatureAlgorithm == cert.SignatureAlgorithm || *other.SignatureAlgorithm != *cert.SignatureAlgorithm {
		t.Fatal("signature algorithm was not copied by value")
	}
	for _, principal := range []*CertPrincipal{&other.Subject, &other.Issuer} {
		principal.OrganizationNames[0] = "other"
		principal.OrganizationUnitNames[0] = "other"
	}
	for _, principal := range []*CertPrincipal{&cert.Subject, &cert.Issuer} {
		if principal.OrganizationNames[0] != "org" || principal.OrganizationUnitNames[0] != "unit" {
			t.Fatal("replacement mutated an original principal")
		}
	}
}

func TestCertPrincipal(t *testing.T) {
	attr := principalAttribute
	var p CertPrincipal
	if !p.ParseDistinguishedName(principalName(
		attr(3, 12, ""), attr(3, 12, "A"), attr(3, 4, "B"),
		attr(7, 19, "L"), attr(8, 12, "S"), attr(6, 12, "ZZ"),
		attr(10, 12, "First"), attr(10, 12, "Second"), attr(11, 12, "Unit"), attr(4, 4, "ignored"),
	), pki.DefaultPrintableString) ||
		p.CommonName != "A" || p.LocalityName != "L" || p.StateOrProvinceName != "S" || p.CountryName != "ZZ" ||
		strings.Join(p.OrganizationNames, ",") != "First,Second" || strings.Join(p.OrganizationUnitNames, ",") != "Unit" || p.GetDisplayName() != "A" {
		t.Fatalf("principal %+v", p)
	}
	p.CommonName = ""
	if p.GetDisplayName() != "First" {
		t.Fatal("missing O")
	}
	p.OrganizationNames = nil
	if p.GetDisplayName() != "Unit" {
		t.Fatal("missing OU")
	}
	p.OrganizationUnitNames = nil
	if p.GetDisplayName() != "" {
		t.Fatal("empty principal")
	}
	for _, id := range []byte{3, 6, 7, 8, 10, 11} {
		if new(CertPrincipal).ParseDistinguishedName(principalName(attr(id, 4, "bad")), pki.DefaultPrintableString) {
			t.Fatalf("accepted octet string for .%d", id)
		}
		got := new(CertPrincipal).ParseDistinguishedName(principalName(attr(id, 12, "ok"), attr(id, 4, "bad")), pki.DefaultPrintableString)
		if got != (id != 10 && id != 11) {
			t.Fatalf("duplicate .%d: %v", id, got)
		}
	}
	bad := principalName(attr(3, 19, "\xff"))
	if new(CertPrincipal).ParseDistinguishedName(bad, pki.DefaultPrintableString) || !new(CertPrincipal).ParseDistinguishedName(bad, pki.AsUTF8Hack) {
		t.Fatal("PrintableString handling")
	}
}

func TestCertificateEntry(t *testing.T) {
	_, raw := testCertificate(t, "proxy")
	peer := CreateFromDERCertChain([][]byte{raw, {1}})
	if peer == nil || len(peer.CertBuffers) != 2 || peer.Subject.CommonName != "proxy.example" || peer.Issuer.CommonName != "proxy.example" || peer.SignatureAlgorithm == nil || *peer.SignatureAlgorithm != pki.EcdsaSha256 || len(peer.SerialNumber) != 20 || peer.ValidStart != time.Date(2026, 12, 18, 3, 53, 23, 0, time.UTC).Unix() || peer.ValidExpiry-peer.ValidStart != 7*86400 {
		t.Fatalf("leaf or intermediates %+v", peer)
	}
	if CreateFromDERCertChain(nil) != nil || CreateFromDERCertChain([][]byte{raw[:len(raw)-1]}) != nil {
		t.Fatal("invalid DER")
	}
	oid := []byte{6, 3, 0x55, 4, 3}
	for _, i := range []int{bytes.Index(raw, oid), bytes.LastIndex(raw, oid)} {
		bad := bytes.Clone(raw)
		bad[i+len(oid)] = 4
		if parseCertificateFromBuffer(bad, nil) == nil {
			t.Fatal("test must reach the additional leaf field check")
		}
		if CreateFromDERCertChain([][]byte{bad}) != nil {
			t.Fatal("accepted unsupported CN encoding")
		}
	}
	badSig := bytes.Clone(raw)
	badSig[len(badSig)-1] ^= 1
	if CreateFromDERCertChain([][]byte{badSig}) == nil {
		t.Fatal("signature checking belongs to path verification")
	}
}

func principalFields(p *CertPrincipal) string {
	var b strings.Builder
	emit := func(s string) { fmt.Fprintf(&b, "%x|", s) }
	emit(p.CommonName)
	emit(p.LocalityName)
	emit(p.StateOrProvinceName)
	emit(p.CountryName)
	for _, s := range p.OrganizationNames {
		emit(s)
	}
	b.WriteByte('/')
	for _, s := range p.OrganizationUnitNames {
		emit(s)
	}
	b.WriteByte('/')
	emit(p.GetDisplayName())
	return b.String()
}

func TestCertificateEntryReference(t *testing.T) {
	path := os.Getenv("NAIVE_TLS_X509_REFERENCE")
	if path == "" {
		t.Skip("run python -m tools verify to enable the upstream reference")
	}
	var input bytes.Buffer
	var expected []string
	certs, names := 0, 0
	check := func(kind byte, data []byte) {
		fmt.Fprintf(&input, "%c%x\n", kind, data)
		text := "-"
		if kind == 'C' {
			certs++
			if c := CreateFromDERCertChain([][]byte{data}); c != nil {
				alg := -1
				if c.SignatureAlgorithm != nil {
					alg = int(*c.SignatureAlgorithm)
				}
				text = principalFields(&c.Subject) + principalFields(&c.Issuer) + fmt.Sprintf("%d|%d|%x|%d", c.ValidStart, c.ValidExpiry, []byte(c.SerialNumber), alg)
			}
		} else {
			names++
			var p CertPrincipal
			mode := pki.DefaultPrintableString
			if kind == 'U' {
				mode = pki.AsUTF8Hack
			}
			if p.ParseDistinguishedName(data, mode) {
				text = principalFields(&p)
			}
		}
		expected = append(expected, text)
	}
	_, raw := testCertificate(t, "proxy")
	check('C', raw)
	for i := range raw {
		check('C', raw[:i])
		m := bytes.Clone(raw)
		m[i] ^= 0x80
		check('C', m)
	}
	oid := []byte{6, 3, 0x55, 4, 3}
	for _, i := range []int{bytes.Index(raw, oid), bytes.LastIndex(raw, oid)} {
		for tag := 0; tag < 256; tag++ {
			m := bytes.Clone(raw)
			m[i+len(oid)] = byte(tag)
			check('C', m)
		}
	}
	for _, raw := range compiledRoots(t) {
		check('C', raw)
	}
	attr := principalAttribute
	for _, mode := range []byte{'N', 'U'} {
		for _, id := range []byte{3, 4, 6, 7, 8, 10, 11, 12} {
			for tag := byte(0); tag < 32; tag++ {
				for _, s := range []string{"", "a", "test", "A\x00B", "\xff", "\x00x", "\x00\x00\x00x", "\xff\xff\xff\xff"} {
					check(mode, principalName(attr(id, tag, s)))
					check(mode, principalName(attr(id, 12, "1"), attr(id, tag, s)))
				}
			}
		}
	}
	cmd := exec.Command(path)
	cmd.Stdin = &input
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != len(expected) {
		t.Fatalf("%d vs %d", len(lines), len(expected))
	}
	for i, want := range lines {
		if got := expected[i]; got != want {
			t.Fatalf("case %d got %q upstream %q", i, got, want)
		}
	}
	t.Logf("matched %d leaf inputs and %d principal inputs", certs, names)
}

func TestCertificateBufferOwnership(t *testing.T) {
	_, raw := testCertificate(t, "proxy")
	leaf := bytes.Clone(raw)
	intermediate := []byte{1, 2}
	chain := [][]byte{leaf, intermediate}
	quic := CreateFromDERCertChain(chain)
	tcp := CreateX509CertificateFromBuffers(chain)
	if quic == nil || tcp == nil || CreateX509CertificateFromBuffers(nil) != nil {
		t.Fatal("certificate construction")
	}
	if &tcp.CertBuffers[0][0] != &leaf[0] || &tcp.CertBuffers[1][0] != &intermediate[0] {
		t.Fatal("TCP did not reuse immutable certificate buffers")
	}
	chain[0], chain[1] = nil, nil
	if len(tcp.CertBuffers[0]) == 0 || len(tcp.CertBuffers[1]) == 0 {
		t.Fatal("TCP retained the caller's mutable chain container")
	}
	leaf[0] ^= 1
	intermediate[0] ^= 1
	if !bytes.Equal(quic.CertBuffers[0], raw) || !bytes.Equal(quic.CertBuffers[1], []byte{1, 2}) {
		t.Fatal("QUIC retained a borrowed DER view")
	}
}

func TestEncodeTrustAnchorIDsByValue(t *testing.T) {
	ids := [][]byte{{2}, {1, 3}, {1}}
	encoded := EncodeTLSRequestedTrustAnchorIDList(ids)
	if !bytes.Equal(encoded, []byte{1, 1, 2, 1, 3, 1, 2}) || ids[0][0] != 2 || len(ids[1]) != 2 {
		t.Fatalf("encoded=%x input=%x", encoded, ids)
	}
}

func TestParsedCertificateBufferOwnership(t *testing.T) {
	_, leaf := testCertificate(t, "proxy")
	_, intermediate := testCertificate(t, "second")
	peer := CreateFromDERCertChain([][]byte{leaf, intermediate})
	if peer == nil {
		t.Fatal("failed to construct peer chain")
	}
	path := new(pki.CertPathBuilderResultPath)
	for i, buf := range peer.CertBuffers {
		parsed := parseCertificateFromBuffer(buf, nil)
		if parsed == nil || &parsed.Cert[0] != &buf[0] || cap(parsed.Cert) != len(buf) {
			t.Fatalf("certificate %d did not retain exactly its immutable DER span", i)
		}
		path.Certs = append(path.Certs, parsed)
	}
	if createVerifiedCertChain(peer, path) != peer {
		t.Fatal("replaced a chain with identical buffers")
	}

	// Raw DER can belong to the caller or be a view into a larger response.
	// A separate buffer with the same bytes has a different identity.
	raw := make([]byte, len(intermediate), 1<<20)
	copy(raw, intermediate)
	other := pki.CreateParsedCertificateFromBuffer(bytes.Clone(raw), defaultParseCertificateOptions(), nil)
	raw[0] ^= 1
	if other == nil || !bytes.Equal(other.Cert, intermediate) || cap(other.Cert) != len(intermediate) {
		t.Fatal("raw DER was not copied to a certificate-sized span")
	}
	path.Certs[1] = other
	updated := createVerifiedCertChain(peer, path)
	if updated == peer || &updated.CertBuffers[0][0] != &peer.CertBuffers[0][0] ||
		&updated.CertBuffers[1][0] != &other.Cert[0] {
		t.Fatal("expected the original leaf and the new intermediate buffer")
	}
}
