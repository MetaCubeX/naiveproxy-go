package pki

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"sort"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

func (t *trace) tree(data der.Input) {
	tree := NewMerkleTreeInMemory(nil)
	for i := byte(0); i < data[0]; i++ {
		tree.Append([]byte{i})
	}
	s := Subtree{uint64(data[1]), uint64(data[2])}
	t.flag(s.IsValid())
	t.num(int(s.Split()))
	t.num(int(s.Left().Size()))
	t.num(int(s.Right().Size()))
	if !s.IsValid() || s.End > tree.Size() {
		return
	}
	hash := tree.SubtreeHash(s)
	t.dump(hash[:])
	for i := s.Start; i < s.End; i++ {
		p := tree.SubtreeInclusionProof(i, s)
		t.dump(p)
		h := tree.GetNode(0, i)
		root := EvaluateMerkleSubtreeInclusionProof(p, i, h, s)
		t.flag(root != nil)
		if root != nil {
			t.dump(root[:])
		}
		t.flag(EvaluateMerkleSubtreeInclusionProof(append(p, 1), i, h, s) != nil)
	}
	a := NewMTCAnchor([]byte{1, 2, 3}, EcdsaSha256, nil, []LogTrustedSubtrees{{1, []TrustedSubtree{{s, hash}}}})
	var store TrustStoreInMemory
	t.flag(a.IsValid())
	t.text(a.TrustedSubtreesDebugString())
	t.flag(store.AddMTCTrustAnchor(a))
	t.flag(store.AddMTCTrustAnchor(a))
	t.flag(store.ContainsMTCAnchor(a))
	t.dump(a.AsCert().Cert)
	t.text(a.NormalizedSubject())
	t.dump(a.SubtreeHash(1, s)[:])
}

func (t *trace) policies(set PolicySet) {
	var ids []string
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	list(t, ids)
}

const testA, testB = "\x2a\x03", "\x2a\x04"

func (t *trace) chain(kind byte, data der.Input) {
	trust := CertificateTrust{CertificateTrustType(data[0]), data[1]&1 != 0, data[1]&2 != 0, data[1]&4 != 0, data[1]&8 != 0}
	t.text(trust.ToDebugString())
	t.text(CertificateTrustFromDebugString(trust.ToDebugString()).ToDebugString())
	purpose := KeyPurpose(data[2])
	explicit, mapping, any := data[3]&1 != 0, data[3]&2 != 0, data[3]&4 != 0
	initial := make(PolicySet)
	for i, id := range []string{testA, testB, kAnyPolicyOid} {
		if data[4]&(1<<i) != 0 {
			initial[id] = struct{}{}
		}
	}
	time := der.GeneralizedTime{Year: 2000 + uint16(data[5]), Month: 1, Day: 1}
	delegate := &SimplePathBuilderDelegate{2048, Strong}
	var certs ParsedCertificateList
	var store TrustStoreInMemory
	var source CertIssuerSourceStatic
	for pos := 9; pos < len(data); {
		role := data[pos]
		n := int(binary.BigEndian.Uint16(data[pos+1:]))
		pos += 3
		var errors CertErrors
		c := CreateParsedCertificateFromBuffer(bytes.Clone(data[pos:pos+n]), ParseCertificateOptions{}, &errors)
		if c == nil {
			panic(errors.ToDebugString())
		}
		pos += n
		certs = append(certs, c)
		switch role {
		case 1:
			store.AddCertificate(c, trust)
		case 2:
			store.AddCertificateWithUnspecifiedTrust(c)
		case 3:
			store.AddDistrustedCertificateForTest(c)
		case 5:
			source.AddCert(c)
			fallthrough
		case 4:
			source.AddCert(c)
		}
	}
	if kind == 'T' {
		var stores TrustStoreCollection
		var other TrustStoreInMemory
		stores.AddTrustStore(&store)
		stores.AddTrustStore(&other)
		other.AddTrustAnchorWithConstraints(certs[0])
		for _, c := range certs {
			t.flag(store.Contains(c))
			t.text(stores.GetTrust(c).ToDebugString())
			var found ParsedCertificateList
			stores.SyncGetIssuersOf(c, &found)
			source.SyncGetIssuersOf(c, &found)
			t.num(len(found))
			for _, issuer := range found {
				t.dump(issuer.TBS.SerialNumber)
			}
		}
		store.AddDistrustedCertificateBySPKI(string(certs[0].TBS.SPKITLV))
		store.Clear()
		t.flag(store.IsEmpty())
		t.text(stores.GetTrust(certs[0]).ToDebugString())
		return
	}
	if kind == 'X' {
		var errors CertPathErrors
		policies := PolicySet{testB: {}}
		VerifyCertificateChain(certs, TrustAnchor{Trust: trust}, delegate, time, purpose, explicit, initial, mapping, any, &policies, &errors)
		t.flag(errors.ContainsHighSeverityErrors())
		t.text(errors.ToDebugString(certs))
		t.policies(policies)
		return
	}
	builder := NewCertPathBuilder(certs[0], &store, delegate, time, purpose, explicit, initial, mapping, any)
	builder.AddCertIssuerSource(&source)
	builder.SetIterationLimit(uint32(data[6]))
	builder.SetDepthLimit(uint32(data[7]))
	builder.SetValidPathLimit(int(data[8]))
	result := builder.Run()
	status := func(v VerifyError) { t.num(int(v.Code)); t.num(v.Index); t.text(v.DiagnosticString) }
	t.flag(result.HasValidPath())
	status(result.GetBestPathVerifyError())
	t.num(result.BestResultIndex)
	t.num(int(result.IterationCount))
	t.num(int(result.MaxDepthSeen))
	t.flag(result.ExceededIterationLimit)
	t.flag(result.ExceededDeadline)
	t.num(len(result.Paths))
	for _, p := range result.Paths {
		t.flag(p.IsValid())
		status(p.GetVerifyError())
		t.text(p.LastCertTrust.ToDebugString())
		t.num(len(p.Certs))
		for _, cert := range p.Certs {
			t.dump(cert.TBS.SerialNumber)
		}
		t.text(p.Errors.ToDebugString(p.Certs))
		t.policies(p.UserConstrainedPolicySet)
	}
}

// The scalars are small, public fixture identifiers. The deterministic
// signature calculation is only for generating repeatable signed test paths.
func fixtureSign(tbs string, signer byte) string {
	integer := func(n *big.Int) string {
		s := string(n.Bytes())
		if s[0] >= 0x80 {
			s = "\x00" + s
		}
		return tlv(2, s)
	}
	digest := sha256.Sum256([]byte(tbs))
	nonce := sha256.Sum256(append([]byte{signer}, digest[:]...))
	curve := elliptic.P256()
	n := curve.Params().N
	k := new(big.Int).SetBytes(nonce[:])
	r, _ := curve.ScalarBaseMult(nonce[:])
	r.Mod(r, n)
	s := new(big.Int).Mul(r, big.NewInt(int64(signer)))
	s.Add(s, new(big.Int).SetBytes(digest[:]))
	s.Mul(s, k.ModInverse(k, n)).Mod(s, n)
	return seq(integer(r) + integer(s))
}

func fixtureSPKI(key byte) string {
	curve := elliptic.P256()
	x, y := curve.ScalarBaseMult([]byte{key})
	return seq(seq(oid("\x2a\x86\x48\xce\x3d\x02\x01")+oid("\x2a\x86\x48\xce\x3d\x03\x01\x07")) + tlv(3, "\x00"+string(elliptic.Marshal(curve, x, y))))
}

func signedCert(serial byte, subject, issuer string, key, signer byte, extensions string) string {
	name := func(s string) string { return seq(rdn(attr(kTypeCommonNameOid, 12, s))) }
	validity := seq(tlv(23, "240101000000Z") + tlv(23, "300101000000Z"))
	alg := seq(oid(kOidEcdsaWithSha256))
	if extensions != "" {
		extensions = tlv(0xa3, seq(extensions))
	}
	spki := seq("")
	if key != 0 {
		spki = fixtureSPKI(key)
	}
	tbs := seq(tlv(0xa0, tlv(2, "\x02")) + tlv(2, string([]byte{serial})) + alg + name(issuer) + validity + name(subject) + spki + extensions)
	return seq(tbs + alg + tlv(3, "\x00"+fixtureSign(tbs, signer)))
}
func pathInput(kind byte, header []byte, roles []byte, certs ...string) pkiCase {
	data := append(der.Input(nil), header...)
	for i, cert := range certs {
		role := byte(0)
		if i < len(roles) {
			role = roles[i]
		}
		data = append(data, role, byte(len(cert)>>8), byte(len(cert)))
		data = append(data, cert...)
	}
	return pkiCase{kind, data}
}

var fixtureCA = ext(kBasicConstraintsOid, true, seq("\x01\x01\xff"))
var fixtureLeaf = ext(kExtKeyUsageOid, false, seq(oid(kServerAuth))) + ext(kSubjectAltNameOid, false, seq(tlv(0x82, "www.example.org")))

func TestChainReference(t *testing.T) {
	var cases []pkiCase
	root := signedCert(1, "Root", "Root", 1, 1, fixtureCA)
	inter := signedCert(2, "Issuer", "Root", 2, 1, fixtureCA)
	leaf := signedCert(3, "Leaf", "Issuer", 3, 2, fixtureLeaf)
	add := func(trust, flags, purpose, policy, initial, year byte, certs ...string) {
		cases = append(cases, pathInput('X', []byte{trust, flags, purpose, policy, initial, year, 0, 0, 0}, nil, certs...))
	}
	for trust := byte(0); trust < 5; trust++ {
		add(trust, 0, 1, 0, 4, 26)
		for flags := byte(0); flags < 16; flags++ {
			add(trust, flags, 1, 0, 4, 26, root)
			add(trust, flags, 1, 0, 4, 23, leaf)
			add(trust, flags, 1, 0, 4, 31, leaf, inter, root)
			cases = append(cases, pathInput('T', []byte{trust, flags, 1, 0, 4, 26, 0, 0, 0}, []byte{1, 1, 3, 4, 5, 2}, leaf, inter, root, inter, root, signedCert(4, "Issuer", "Root", 2, 1, "")))
		}
	}
	for key := byte(0); key <= byte(C2PAManifest); key++ {
		add(2, 7, key, 0, 4, 26, leaf, inter, root)
		add(2, 7, key, 0, 4, 26, inter, root)
	}
	policy := func(ids ...string) string {
		var p string
		for _, id := range ids {
			p += seq(oid(id))
		}
		return ext(kCertificatePoliciesOid, true, seq(p))
	}
	mapping := func(a, b string) string { return ext(kPolicyMappingsOid, true, seq(seq(oid(a)+oid(b)))) }
	a, b, all := policy(testA), policy(testB), policy(kAnyPolicyOid)
	for _, caPolicy := range []string{"", a, all, a + mapping(testA, testB), all + mapping(testA, testB), a + mapping(kAnyPolicyOid, testB), b + mapping(testA, testB), policy(testA, testB) + mapping(testA, testB), all + ext(kInhibitAnyPolicyOid, true, tlv(2, "\x00")), a + ext(kPolicyConstraintsOid, true, seq(tlv(0x80, "\x00")+tlv(0x81, "\x00")))} {
		ca := signedCert(2, "Issuer", "Root", 2, 1, fixtureCA+caPolicy)
		for _, l := range []string{"", a, b, all, policy(testA, kAnyPolicyOid), b + ext(kPolicyConstraintsOid, true, seq(tlv(0x80, "\x00")))} {
			end := signedCert(3, "Leaf", "Issuer", 3, 2, fixtureLeaf+l)
			for flags := byte(0); flags < 8; flags++ {
				for _, initial := range []byte{0, 1, 2, 3, 4, 7} {
					add(2, 7, 1, flags, initial, 26, end, ca, root)
				}
			}
		}
	}
	for _, extensions := range []string{"", ext(kBasicConstraintsOid, true, seq("")), ext(kBasicConstraintsOid, true, seq("\x01\x01\xff\x02\x01\x00")),
		fixtureCA + ext(kKeyUsageOid, true, tlv(3, "\x07\x80")), fixtureCA + ext(kKeyUsageOid, true, tlv(3, "\x02\x04")),
		fixtureCA + ext(kNameConstraintsOid, true, seq(tlv(0xa0, seq(tlv(0x82, "example.net"))))),
		fixtureCA + ext(kNameConstraintsOid, true, seq(tlv(0xa1, seq(tlv(0x82, "example.org"))))),
		fixtureCA + ext("\x2a\x03\x04", true, seq("")), fixtureCA + ext(kCtPoisonOid, true, tlv(5, "")), fixtureCA + ext(kExtKeyUsageOid, false, seq(oid(kClientAuth)))} {
		add(2, 7, 1, 0, 4, 26, leaf, signedCert(2, "Issuer", "Root", 2, 1, extensions), root)
		add(2, 7, 1, 0, 4, 26, leaf, inter, signedCert(1, "Root", "Root", 1, 1, extensions))
		add(2, 7, 1, 0, 4, 26, signedCert(3, "Leaf", "Issuer", 3, 2, extensions), inter, root)
	}
	for _, end := range []string{signedCert(3, "Leaf", "Wrong", 3, 2, fixtureLeaf), signedCert(3, "Leaf", "Issuer", 0, 2, fixtureLeaf), signedCert(3, "Leaf", "Issuer", 3, 1, fixtureLeaf)} {
		add(2, 7, 1, 0, 4, 26, end, inter, root)
	}
	add(2, 7, 1, 0, 4, 26, leaf, signedCert(2, "Issuer", "Root", 0, 1, fixtureCA), root)
	add(2, 7, 1, 0, 4, 26, leaf, inter, signedCert(1, "Root", "Root", 0, 1, fixtureCA))
	comparePKI(t, cases, "1fc6d4d9f3bacebdb034c4525d699be14d4f0b1b0d47dde2285c435494bcd544")
}
func TestTreeReference(t *testing.T) {
	var cases []pkiCase
	for i := byte(0); i < 17; i++ {
		for j := i; j < 20; j++ {
			cases = append(cases, pkiCase{'L', der.Input{17, i, j}})
		}
	}
	comparePKI(t, cases, "a0a3b36f2140fc375f9cc7650e666fe6567e5a3c9a21c7119eb06eb34b50bef4")
}
func TestPathReference(t *testing.T) {
	var cases []pkiCase
	root := signedCert(1, "Root", "Root", 1, 1, fixtureCA)
	inter := signedCert(2, "Issuer", "Root", 2, 1, fixtureCA)
	leaf := signedCert(3, "Leaf", "Issuer", 3, 2, fixtureLeaf)
	second := signedCert(4, "Root 2", "Root 2", 4, 4, fixtureCA)
	cross := signedCert(5, "Issuer", "Root 2", 2, 4, fixtureCA)
	bad := signedCert(6, "Issuer", "Root", 6, 1, fixtureCA)
	loop := signedCert(7, "Issuer", "Issuer", 2, 2, fixtureCA)
	missing := signedCert(8, "Issuer", "Missing", 2, 2, fixtureCA)
	aki := signedCert(9, "Leaf", "Issuer", 3, 2, fixtureLeaf+ext(kAuthorityKeyIdentifierOid, false, seq(tlv(0x80, "match"))))
	ski := signedCert(10, "Issuer", "Root", 2, 1, fixtureCA+ext(kSubjectKeyIdentifierOid, false, tlv(4, "match")))
	mismatch := signedCert(11, "Issuer", "Root", 6, 1, fixtureCA+ext(kSubjectKeyIdentifierOid, false, tlv(4, "wrong")))
	for trust := byte(0); trust < 5; trust++ {
		for _, options := range [][]byte{{0, 20, 0, 1}, {8, 20, 0, 1}, {7, 1, 0, 1}, {15, 2, 0, 0}, {0, 0, 0, 0}, {0, 20, 1, 1}, {6, 20, 2, 0}, {0, 20, 3, 2}} {
			add := func(roles []byte, certs ...string) {
				cases = append(cases, pathInput('I', []byte{trust, options[0], 1, 0, 4, 26, options[1], options[2], options[3]}, roles, certs...))
			}
			add([]byte{1}, root)
			add([]byte{1}, leaf)
			add([]byte{0, 4, 1}, leaf, inter, root)
			add([]byte{0, 1, 1}, leaf, inter, root)
			add([]byte{0, 1, 4}, leaf, loop, root)
			add([]byte{0, 4, 4, 1, 4, 1}, leaf, inter, bad, root, cross, second)
			add([]byte{0, 5, 5, 1, 2, 3}, leaf, inter, loop, root, cross, second)
			add([]byte{0, 4, 4, 4, 1, 4, 1}, leaf, inter, loop, missing, root, cross, second)
			add([]byte{0, 4, 1, 4, 1, 4, 1}, aki, ski, mismatch, inter, root, cross, second)
			add([]byte{0, 3, 3, 4, 1, 1}, aki, ski, mismatch, inter, root, second)
			add([]byte{0, 2, 2, 1, 2, 1}, aki, inter, missing, root, ski, mismatch)
			add([]byte{0, 4, 4, 1, 4, 3}, aki, ski, mismatch, root, inter, second)
		}
	}
	comparePKI(t, cases, "65cb8c89214bd980d5544a99ccda1c71ea0f998d6753e762b1c770c069c43905")
}

func TestIssuerOrderReference(t *testing.T) {
	// The first matching DER wins for repeated trust entries. Equal issuer
	// candidates keep the source's registration order through the stable sort.
	root := signedCert(1, "Root", "Root", 1, 1, fixtureCA)
	first := signedCert(2, "Issuer", "Root", 2, 1, fixtureCA)
	second := signedCert(3, "Issuer", "Root", 2, 1, fixtureCA)
	leaf := signedCert(4, "Leaf", "Issuer", 3, 2, fixtureLeaf)
	header := []byte{byte(TrustedAnchor), 0, 1, 0, 4, 26, 20, 0, 1}
	var cases []pkiCase
	for _, roles := range [][]byte{{0, 1, 2, 3}, {0, 3, 2, 1}, {0, 4, 5, 4}} {
		cases = append(cases, pathInput('T', header, roles, leaf, first, second, first))
	}
	for _, roles := range [][]byte{{0, 4, 4, 1}, {0, 2, 2, 1}} {
		cases = append(cases,
			pathInput('I', header, roles, leaf, first, second, root),
			pathInput('I', header, roles, leaf, second, first, root))
	}
	comparePKI(t, cases, "01fdcd1a8018251c66a2aa407233f8b085e0a37ad3c3e3781664adeeb948638c")
}

func TestPolicyMappingPathReference(t *testing.T) {
	// Exercise a shared child of two policy parents and a self-issued CA.
	// The latter carries anyPolicy even when the inhibit counter is zero.
	const child = "\x2a\x05"
	policies := func(ids ...string) string {
		var list string
		for _, id := range ids {
			list += seq(oid(id))
		}
		return ext(kCertificatePoliciesOid, true, seq(list))
	}
	mappings := ext(kPolicyMappingsOid, true, seq(
		seq(oid(testA)+oid(child))+seq(oid(testB)+oid(child))))
	parents := policies(testA, testB) + mappings
	root := signedCert(1, "Root", "Root", 1, 1, fixtureCA)
	require := ext(kPolicyConstraintsOid, true, seq(tlv(0x80, "\x00")))
	inhibit := ext(kInhibitAnyPolicyOid, true, tlv(2, "\x00"))
	var cases []pkiCase
	for _, constraints := range []string{"", require, inhibit, require + inhibit} {
		upper := signedCert(2, "Issuer", "Root", 2, 1, fixtureCA+parents+constraints)
		for _, subject := range []string{"Issuer", "Intermediate"} {
			lower := signedCert(3, subject, "Issuer", 3, 2, fixtureCA+policies(kAnyPolicyOid))
			for _, leafPolicies := range []string{policies(child), policies(testA), policies(kAnyPolicyOid)} {
				leaf := signedCert(4, "Leaf", subject, 4, 3, fixtureLeaf+leafPolicies)
				for _, flags := range []byte{0, 1, 2, 4, 7} {
					for _, initial := range []byte{1, 2, 3, 4} {
						cases = append(cases, pathInput('X', []byte{2, 7, 1, flags, initial, 26, 0, 0, 0}, nil, leaf, lower, upper, root))
					}
				}
			}
		}
	}
	comparePKI(t, cases, "db70178104f7282357c9f86ccd3e95ce56d6cf9afe8f0191d359899089c4b931")
}

func TestIssuerSetUsesCompleteDER(t *testing.T) {
	it := newCertIssuersIter(new(ParsedCertificate), nil, new(TrustStoreInMemory))
	first := &ParsedCertificate{Cert: der.Input{0x30, 1, 2}}
	duplicate := &ParsedCertificate{Cert: der.Input{0x30, 1, 2}}
	other := &ParsedCertificate{Cert: der.Input{0x30, 1, 3}}
	it.addIssuers(ParsedCertificateList{first, duplicate, other})
	it.addIssuers(ParsedCertificateList{duplicate})
	if len(it.issuers) != 2 || it.issuers[0].cert != first || it.issuers[1].cert != other {
		t.Fatal("issuer deduplication changed the first occurrence or insertion order")
	}
}

func TestPathLoopKeyReference(t *testing.T) {
	// The candidate set compares complete DER. Loop detection only compares
	// the normalized subject, encoded SAN extension and SPKI of the current path.
	san := func(name string) string {
		return ext(kSubjectAltNameOid, false, seq(tlv(0x82, name)))
	}
	root := signedCert(1, "Root", "Root", 1, 1, fixtureCA)
	leaf := signedCert(2, "Leaf", "Issuer", 3, 2, fixtureLeaf)
	var cases []pkiCase
	for _, key := range []byte{2, 4} {
		first := signedCert(3, "Issuer", "Issuer", 2, key, fixtureCA+san("ca.example"))
		for _, names := range []string{"", san("ca.example"), san("CA.example")} {
			next := signedCert(4, "issuer", "Root", key, 1, fixtureCA+names)
			for _, limit := range []byte{0, 1} {
				cases = append(cases, pathInput('I', []byte{byte(TrustedAnchor), 0, 1, 0, 4, 26, 20, 0, limit},
					[]byte{0, 4, 4, 5, 1}, leaf, first, first, next, root))
			}
		}
	}
	comparePKI(t, cases, "329a142aa88d2fc866b589f185724e6ccf92d30fcb13962a7c7fa3b7ea821522")
}

func TestCertPathErrorBuckets(t *testing.T) {
	var errors CertPathErrors
	data := der.Input{0x10, 0xff, 0x12}
	errors.GetErrorsForCert(0).AddWarning("test-warning", CreateCertErrorParams2Der("encoded", data[:2], "part", data[2:]))
	data[0], data[2] = 0, 0
	errors.GetErrorsForCert(3).AddError("test-error", CreateCertErrorParams2SizeT("actual", 15, "minimum", 31))
	errors.GetOtherErrors().AddError("test-error", CreateCertErrorParams1SizeT("offset", 140))
	depth := 42
	if id, ok := errors.FindSingleHighSeverityError(&depth); !ok || id != "test-error" || depth != -1 {
		t.Fatalf("error %q, ok %t, depth %d", id, ok, depth)
	}
	if errors.LookupErrorsForCert(1) == nil || errors.LookupErrorsForCert(4) != nil {
		t.Fatal("unexpected certificate error range")
	}
	// CertPathErrors::ToDebugString, including the blank line after each group.
	const want = `----- Certificate i=0 -----
WARNING: test-warning
  encoded: 10FF
  part: 12

----- Certificate i=3 -----
ERROR: test-error
  actual: 15
  minimum: 31

----- Other errors (not certificate specific) -----
ERROR: test-error
  offset: 140

`
	if got := errors.ToDebugString(nil); got != want {
		t.Fatalf("errors = %q, want %q", got, want)
	}
}
