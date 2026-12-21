package pki

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/base64"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

// Match testdata/reference.cc field by field, including failed parses.
type trace struct{ strings.Builder }

func (t *trace) num(n int) { fmt.Fprintf(t, "%d;", n) }
func (t *trace) flag(ok bool) {
	if ok {
		t.num(1)
	} else {
		t.num(0)
	}
}

func (t *trace) dump(v []byte) { fmt.Fprintf(t, "%x;", v) }
func (t *trace) text(v string) { t.dump([]byte(v)) }
func (t *trace) input(v *der.Input) {
	t.flag(v != nil)
	if v != nil {
		t.dump(*v)
	}
}

func opt[T ~int | ~uint8](t *trace, v *T) {
	if v != nil {
		t.num(int(*v))
	} else {
		t.num(-1)
	}
}

func list[T ~string | ~[]byte](t *trace, vs []T) {
	t.num(len(vs))
	for _, v := range vs {
		t.dump([]byte(v))
	}
}

func (t *trace) names(g *GeneralNames) {
	t.num(int(g.PresentNameTypes))
	list(t, g.OtherNames)
	list(t, g.RFC822Names)
	list(t, g.DNSNames)
	list(t, g.X400Addresses)
	list(t, g.DirectoryNames)
	list(t, g.EDIPartyNames)
	list(t, g.UniformResourceIdentifiers)
	list(t, g.IPAddresses)
	list(t, g.RegisteredIDs)
	t.num(len(g.IPAddressRanges))
	for _, ip := range g.IPAddressRanges {
		t.dump(ip.Address)
		t.dump(ip.Mask)
	}
}

func (t *trace) constraints(nc *NameConstraints) {
	t.num(int(nc.ConstrainedNameTypes))
	t.names(&nc.PermittedSubtrees)
	t.names(&nc.ExcludedSubtrees)
	for _, s := range []string{
		"",
		".",
		"example.com",
		".example.com",
		"A.Example.com.",
		"badexample.com",
		"*.example.com",
		"a.b.example.com",
		"bad.example.com",
	} {
		t.flag(nc.IsPermittedDNSName(s))
	}
	for _, s := range []string{
		"a@b",
		"x@@y",
		"@b",
		"Bad@example.com",
		"bad@example.com",
		"me@foo.example.com",
		"a.b+tag@EXAMPLE.com",
		"x y@a",
	} {
		t.flag(nc.IsPermittedRfc822Name(s, false))
		t.flag(nc.IsPermittedRfc822Name(s, true))
	}
	for _, ip := range []der.Input{{10, 0, 0, 1}, {10, 3, 1, 0}, {192, 168, 1, 1}} {
		t.flag(nc.IsPermittedIP(ip))
	}
	var errors CertErrors
	nc.IsPermittedCert(nil, nil, &errors)
	t.text(errors.ToDebugString())
}

func (t *trace) cert(data der.Input, allow bool) {
	var errors CertPathErrors
	var chain ParsedCertificateList
	ok := CreateAndAddToVector(data, ParseCertificateOptions{AllowInvalidSerialNumbers: allow}, &chain, errors.GetErrorsForCert(0))
	t.flag(ok)
	t.text(errors.ToDebugString(chain))
	if !ok {
		return
	}
	c := chain[0]
	t.num(int(c.TBS.Version))
	t.dump(c.TBS.SerialNumber)
	t.dump(c.TBS.SPKITLV)
	t.dump(c.SignatureAlgorithmTLV)
	t.num(int(c.SignatureValue.UnusedBits()))
	t.dump(c.SignatureValue.Bytes())
	opt(t, c.SignatureAlgorithm)
	t.text(c.NormalizedSubject)
	t.text(c.NormalizedIssuer)
	var subject RDNSequence
	var text string
	t.flag(ParseName(c.TBS.SubjectTLV, &subject) && ConvertToRFC2253(subject, &text))
	t.text(text)
	var keys []string
	for key := range c.Extensions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	t.num(len(keys))
	for _, key := range keys {
		t.text(key)
		t.flag(c.Extensions[key].Critical)
		t.dump(c.Extensions[key].Value)
	}
	t.flag(c.HasBasicConstraints)
	if c.HasBasicConstraints {
		bc := c.BasicConstraints
		t.flag(bc.IsCA)
		t.flag(bc.HasPathLen)
		if bc.HasPathLen {
			t.num(int(bc.PathLen))
		}
	}
	t.flag(c.HasKeyUsage)
	if c.HasKeyUsage {
		t.num(int(c.KeyUsage.UnusedBits()))
		t.dump(c.KeyUsage.Bytes())
	}
	list(t, c.ExtendedKeyUsage)
	if c.SubjectAltNames != nil {
		t.names(c.SubjectAltNames)
	}
	if nc := c.NameConstraints; nc != nil {
		t.constraints(nc)
		var check CertErrors
		nc.IsPermittedCert(der.Input(c.NormalizedSubject), c.SubjectAltNames, &check)
		t.text(check.ToDebugString())
	}
	list(t, c.CAIssuersURIs)
	list(t, c.OCSPURIs)
	list(t, c.PolicyOIDs)
	if c.HasPolicyConstraints {
		opt(t, c.PolicyConstraints.RequireExplicitPolicy)
		opt(t, c.PolicyConstraints.InhibitPolicyMapping)
	}
	for _, m := range c.PolicyMappings {
		t.dump(m.IssuerDomainPolicy)
		t.dump(m.SubjectDomainPolicy)
	}
	opt(t, c.InhibitAnyPolicy)
	t.input(c.SubjectKeyIdentifier)
	if a := c.AuthorityKeyIdentifier; a != nil {
		t.input(a.KeyIdentifier)
		t.input(a.AuthorityCertIssuer)
		t.input(a.AuthorityCertSerialNumber)
	}
}

func (t *trace) algorithm(data der.Input) {
	var c bs.CBS
	c.Init(data)
	nid := digest.ParseDigestAlgorithmNID(&c)
	t.num(int(nid))
	t.num(c.Len())
	if nid != digest.Undef {
		for _, f := range []func(*bs.CBB, *digest.MD) bool{digest.MarshalDigestAlgorithm, digest.MarshalDigestAlgorithmNoParams} {
			var b bs.CBB
			if !b.Init(0) || !f(&b, digest.GetDigestByNID(nid)) {
				panic("digest marshal failed")
			}
			t.dump(b.Data())
		}
	}
	var hash DigestAlgorithm
	if ParseHashAlgorithm(data, &hash) {
		t.num(int(hash))
	} else {
		t.num(-1)
	}
	if sig, ok := ParseSignatureAlgorithm(data); ok {
		t.num(int(sig))
		if h, ok := GetTlsServerEndpointDigestAlgorithm(sig); ok {
			t.num(int(h))
		} else {
			t.num(-1)
		}
	} else {
		t.num(-1)
	}
}

func (t *trace) base64(data []byte) {
	var text string
	t.flag(Base64Encode(string(data), &text))
	t.text(text)
	text = ""
	t.flag(Base64Decode(string(data), &text))
	t.text(text)
	tmp := make([]byte, 2*len(data)+128)
	n := base64.DecodeBlock(tmp, data)
	t.num(n)
	if n >= 0 {
		t.dump(tmp[:n])
	}
	var ctx base64.EncodeCtx
	for _, encode := range []bool{false, true} {
		if encode {
			ctx.EncodeInit()
		} else {
			ctx.DecodeInit()
		}
		for off := 0; off < len(data); off += 17 {
			chunk := data[off:]
			if len(chunk) > 17 {
				chunk = chunk[:17]
			}
			if encode {
				ctx.EncodeUpdate(tmp, &n, chunk)
			} else {
				t.num(ctx.DecodeUpdate(tmp, &n, chunk))
			}
			t.dump(tmp[:n])
		}
		if encode {
			ctx.EncodeFinal(tmp, &n)
		} else {
			t.num(ctx.DecodeFinal(&n))
		}
		t.dump(tmp[:n])
	}
	t.text(PEMEncode(string(data), "CERTIFICATE"))
	one, ok := PEMDecodeSingle(string(data), "CERTIFICATE")
	t.flag(ok)
	if ok {
		t.text(one)
	}
	for _, token := range PEMDecode(string(data), []string{"CERTIFICATE", "TEST"}) {
		t.text(token.Type)
		t.text(token.Data)
	}
}

type pkiCase struct {
	kind byte
	data der.Input
}

func (c pkiCase) run() string {
	var t trace
	var errors CertErrors
	data := c.data
	switch c.kind {
	case 'H':
		t.digests(data)
		return t.String()
	case 'J':
		t.mtcEntry(data)
		return t.String()
	case 'O':
		t.ocsp(data)
		return t.String()
	case 'X', 'I', 'T':
		t.chain(c.kind, data)
		return t.String()
	case 'L':
		t.tree(data)
		return t.String()
	case 'C', 'c':
		t.cert(data, c.kind == 'c')
		return t.String()
	case 'D':
		t.policy(data)
		return t.String()
	case 'V':
		t.verify(data)
		return t.String()
	case 'K':
		t.publicKey(data)
		return t.String()
	case 'S':
		t.sponge(data)
		return t.String()
	case 'A':
		t.algorithm(data)
		return t.String()
	case 'B':
		t.base64(data)
		return t.String()
	case 'N', 'n':
		nc := CreateNameConstraints(data, c.kind == 'N', &errors)
		t.flag(nc != nil)
		if nc != nil {
			t.constraints(nc)
		}
	case 'P':
		var policies []PolicyInformation
		t.flag(ParseCertificatePoliciesExtension(data, &policies, &errors))
		for _, p := range policies {
			t.dump(p.PolicyOID)
			for _, q := range p.PolicyQualifiers {
				t.dump(q.QualifierOID)
				t.dump(q.QualifierTLV)
			}
		}
		var oids []der.Input
		t.flag(ParseCertificatePoliciesExtensionOids(data, true, &oids, &errors))
		list(&t, oids)
	case 'R':
		var points []ParsedDistributionPoint
		t.flag(ParseCrlDistributionPoints(data, &points))
		t.num(len(points))
		for _, dp := range points {
			if dp.DistributionPointFullname != nil {
				t.names(dp.DistributionPointFullname)
			}
			t.input(dp.DistributionPointNameRelativeToCRLIssuer)
			t.input(dp.Reasons)
			t.input(dp.CRLIssuer)
		}
	case 'M':
		var text, norm string
		var seq RDNSequence
		t.flag(ParseNameValue(data, &seq) && ConvertToRFC2253(seq, &text))
		t.text(text)
		t.flag(NormalizeName(data, &norm, &errors))
		t.text(norm)
		t.flag(VerifyNameMatch(data, der.Input(norm)))
		t.flag(VerifyNameInSubtree(data, der.Input(norm)))
		var emails []string
		t.flag(FindEmailAddressesInName(data, &emails))
		list(&t, emails)
	case 'G':
		g := CreateGeneralNames(data, &errors)
		t.flag(g != nil)
		if g != nil {
			t.names(g)
		}
	default:
		panic("unknown case")
	}
	t.text(errors.ToDebugString())
	return t.String()
}

func comparePKI(t *testing.T, cases []pkiCase, want string) {
	t.Helper()
	var lines []string
	if exe := os.Getenv("BORINGSSL_PKI_REFERENCE"); exe != "" {
		var stdin bytes.Buffer
		for _, c := range cases {
			fmt.Fprintf(&stdin, "%c%x\n", c.kind, []byte(c.data))
		}
		cmd := exec.Command(exe)
		cmd.Stdin = &stdin
		cmd.Stderr = os.Stderr
		output, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		lines = strings.Split(strings.TrimSuffix(string(output), "\n"), "\n")
		if len(lines) != len(cases) {
			t.Fatalf("got %d lines, want %d", len(lines), len(cases))
		}
	} else if want == "" {
		t.Fatal("external fixtures require BORINGSSL_PKI_REFERENCE")
	}
	sum := sha256.New()
	for i, c := range cases {
		line := c.run()
		if lines != nil && line != lines[i] {
			t.Fatalf("case %d %c%x\nGo   %s\nC++  %s", i, c.kind, []byte(c.data), line, lines[i])
		}
		fmt.Fprintln(sum, line)
	}
	got := fmt.Sprintf("%x", sum.Sum(nil))
	t.Logf("%d inputs, SHA256 %s", len(cases), got)
	if want != "" && got != want {
		t.Fatal("different from pinned BoringSSL PKI trace")
	}
}

func TestPKIReference(t *testing.T) {
	comparePKI(t, pkiCases(), "23bb018c4043a2d5e4f05bffb45264881301a482a148091acf6a75428d593543")
}

// A separate, explicitly selected corpus is always compared to upstream live.
func TestPKIExternalBundle(t *testing.T) {
	path := os.Getenv("BORINGSSL_PKI_BUNDLE")
	if path == "" {
		t.Skip("no additional PEM bundle requested")
	}
	bundle, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cases []pkiCase
	var keys, sigs, policy []pkiCase
	for _, token := range PEMDecode(string(bundle), []string{"CERTIFICATE"}) {
		policy = append(policy, pkiCase{'D', der.Input(token.Data)})
		cases = append(cases, pkiCase{'C', der.Input(token.Data)}, pkiCase{'c', der.Input(token.Data)})
		if cert := CreateParsedCertificateFromBuffer([]byte(token.Data), ParseCertificateOptions{AllowInvalidSerialNumbers: true}, nil); cert != nil {
			keys = append(keys, pkiCase{'K', cert.TBS.SPKITLV})
			if cert.SignatureAlgorithm != nil && cert.SignatureValue.UnusedBits() == 0 {
				sigs = append(sigs, signatureCase(*cert.SignatureAlgorithm, cert.TBS.SPKITLV, cert.SignatureValue.Bytes(), cert.TbsCertificateTLV))
			}
		}
	}
	if len(cases) == 0 {
		t.Fatal("no certificates in bundle")
	}
	comparePKI(t, cases, "")
	if len(keys) > 0 {
		comparePKI(t, keys, "")
	}
	if len(sigs) > 0 {
		comparePKI(t, sigs, "")
	}
	comparePKI(t, policy, "")
}
