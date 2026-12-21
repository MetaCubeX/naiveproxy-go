package pki

import (
	"bytes"
	"strings"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

// Independent fixture builder. The test certificates deliberately have no
// cryptographic signature. ParsedCertificate::Create only parses the fields.
func tlv(tag byte, value string) string {
	n := len(value)
	switch {
	case n < 128:
		return string([]byte{tag, byte(n)}) + value
	case n < 256:
		return string([]byte{tag, 0x81, byte(n)}) + value
	case n < 65536:
		return string([]byte{tag, 0x82, byte(n >> 8), byte(n)}) + value
	default:
		panic("oversized fixture")
	}
}

func seq(v string) string                        { return tlv(0x30, v) }
func oid(v string) string                        { return tlv(6, v) }
func attr(typ string, tag byte, v string) string { return seq(oid(typ) + tlv(tag, v)) }
func rdn(v string) string                        { return tlv(0x31, v) }
func ext(typ string, critical bool, v string) string {
	flag := ""
	if critical {
		flag = "\x01\x01\xff"
	}
	return seq(oid(typ) + flag + tlv(4, v))
}

func fixture(serial, subject, alg, extensions string) string {
	version := tlv(0xa0, tlv(2, "\x02"))
	issuer := seq(rdn(attr(kTypeCommonNameOid, 19, " Sample   CA ")))
	validity := seq(tlv(23, "240229000000Z") + tlv(24, "20500101000000Z"))
	if extensions != "" {
		extensions = tlv(0xa3, seq(extensions))
	}
	body := version + tlv(2, serial) + alg + issuer + validity + seq(subject) + seq("") + extensions
	return seq(seq(body) + alg + tlv(3, "\x00\x12\x34"))
}

func pkiCases() []pkiCase {
	var cases []pkiCase
	add := func(kind byte, data string) { cases = append(cases, pkiCase{kind, der.Input(data)}) }
	mutate := func(kind byte, data string) {
		add(kind, data)
		for i := 0; i < len(data); i++ {
			b := []byte(data)
			b[i] ^= 0x80
			add(kind, string(b))
			b[i] = 0
			add(kind, string(b))
			add(kind, data[:i])
		}
		add(kind, data+"\x00")
	}

	for _, s := range []string{
		"",
		"Zg==",
		"Zh==",
		"Zg==Zg==",
		"Z==Y",
		"AA=A",
		"ABCD \n",
		" AB==\t",
		"AAAA\r\nA===",
		strings.Repeat("ABCD",
			48),
	} {
		add('B', s)
	}
	for i := 0; i <= 160; i++ {
		b := make([]byte, i)
		for j := range b {
			b[j] = byte(j*113 + i)
		}
		add('B', string(b))
	}
	for i := 0; i < 256; i++ {
		for j := 0; j < 4; j++ {
			s := []byte("ABCD")
			s[j] = byte(i)
			add('B', string(s))
		}
	}
	pem := "-----BEGIN CERTIFICATE-----\n Q U\tJ\rD\n-----END CERTIFICATE-----\n"
	other := "-----BEGIN TEST-----QQ==-----END TEST-----"
	mutate('B', other+pem)
	for _, s := range []string{
		pem + pem,
		pem + other,
		"garbage" + pem,
		strings.ReplaceAll(pem,
			"J",
			"!") + pem,
		"-----BEGIN BAD-----" + pem,
		"-----BEGIN CERTIFICATE-----",
	} {
		add('B', s)
	}

	const null = "\x05\x00"
	sig := seq(oid(kOidSha256WithRsaEncryption) + null)
	for _, id := range []string{
		kOidSha1WithRsaEncryption,
		kOidSha1WithRsaSignature,
		kOidSha256WithRsaEncryption,
		kOidSha384WithRsaEncryption,
		kOidSha512WithRsaEncryption,
		kOidEcdsaWithSha1,
		kOidEcdsaWithSha256,
		kOidEcdsaWithSha384,
		kOidEcdsaWithSha512,
		kOidRsaSsaPss,
		kOidAlgMldsa44,
		kOidAlgMldsa65,
		kOidAlgMldsa87,
		kOidAlgMtcProofDraftPlants04,
		"\x2a\x86\x48\x86\xf7\x0d\x02\x04", "\x2a\x86\x48\x86\xf7\x0d\x02\x05", "\x2b\x0e\x03\x02\x1a"} {
		for _, param := range []string{"", null, null + null, "\x05\x01\x00", seq("")} {
			add('A', seq(oid(id)+param))
		}
	}
	hash := func(id byte) string { return seq(oid("\x60\x86\x48\x01\x65\x03\x04\x02"+string([]byte{id})) + null) }
	for i := byte(0); i < 6; i++ {
		mutate('A', hash(i))
		for j := byte(1); j <= 4; j++ {
			for _, salt := range []byte{0, 20, 32, 48, 64, 65} {
				params := tlv(0xa0, hash(i)) + tlv(0xa1, seq(oid(kOidMgf1)+hash(j))) + tlv(0xa2, tlv(2, string([]byte{salt})))
				value := seq(oid(kOidRsaSsaPss) + seq(params))
				if i == 1 && j == 1 && salt == 32 {
					mutate('A', value)
				} else {
					add('A', value)
				}
			}
		}
	}

	cn := rdn(attr(kTypeCommonNameOid, 12, "  EXample. COM  "))
	mail := rdn(attr(kTypeEmailAddressOid, 22, "Bad@example.com"))
	subject := cn + mail
	multi := rdn(attr(kTypeOrganizationNameOid, 19, "ACME") + attr(kTypeCountryNameOid, 12, "US"))
	mutate('M', subject+multi)
	for _, typ := range []string{
		kTypeCommonNameOid,
		kTypeEmailAddressOid,
		kTypeSurnameOid,
		kTypeLocalityNameOid,
		kTypeStateOrProvinceNameOid,
		kTypeOrganizationUnitNameOid,
		kTypeGivenNameOid,
		"\x2a\x03",
		"\x80",
	} {
		for _, tag := range []byte{4, 12, 19, 20, 22, 28, 30} {
			for _, s := range []string{"", " A   B ", "#a+<b>,;\"\\", "\xff", "\x00A", "\x00\x00\x00Z", "\xd8\x00"} {
				add('M', rdn(attr(typ, tag, s)))
			}
		}
	}

	san := seq(tlv(0x82, "a.example.com") +
		tlv(0x81, "bad@example.com") +
		tlv(0x87, "\x0a\x00\x00\x01") +
		tlv(0xa4, seq(cn)) +
		tlv(0x86, "https://example.com") +
		tlv(0x88, "\x2a") +
		tlv(0xa0, "x") +
		tlv(0xa3, "y") +
		tlv(0xa5, "z"))
	mutate('G', san)
	pm := seq(tlv(0x82, "example.com")) + seq(tlv(0x81, "example.com")) + seq(tlv(0x87, "\x0a\x00\x00\x00\xff\x00\x00\x00"))
	ex := seq(tlv(0x82, "bad.example.com")) + seq(tlv(0x81, "Bad@example.com")) + seq(tlv(0x87, "\x0a\x03\x00\x00\xff\xff\x00\x00"))
	nc := seq(tlv(0xa0, pm) + tlv(0xa1, ex))
	mutate('N', nc)
	for _, s := range []string{
		tlv(0x82,
			".example.com"),
		tlv(0x82,
			""),
		tlv(0x81,
			".example.com"),
		tlv(0x81,
			"x@@example.com"),
		tlv(0x81,
			""),
		tlv(0x86,
			"uri"),
		tlv(0xa4,
			seq(cn)),
		tlv(0x87,
			strings.Repeat("\x00",
				32)),
	} {
		for _, tag := range []byte{0xa0, 0xa1} {
			for _, kind := range []byte{'N', 'n'} {
				add(kind, seq(tlv(tag, seq(s))))
			}
		}
	}

	policy := func(id, qual string) string {
		return seq(oid(id) + seq(seq(oid(qual)+tlv(22, "https://example.com/cps"))))
	}
	policies := seq(policy("\x2a\x04", kCpsPointerId) + seq(oid("\x2a\x03")))
	mutate('P', policies)
	for _, id := range []string{kAnyPolicyOid, "\x2a\x03"} {
		for _, q := range []string{kCpsPointerId, kUserNoticeId, "\x2a\x01"} {
			add('P', seq(policy(id, q)))
		}
		for _, extra := range []string{seq(""), seq(seq(oid(kUserNoticeId))), seq(seq(oid(kCpsPointerId) + null + null)), seq("") + null} {
			add('P', seq(seq(oid(id)+extra)))
		}
		add('P', seq(seq(oid(id))+seq(oid(id))))
	}
	mutate('R', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, "https://example.com/crl")))+tlv(0x81, "\x01\x80")+tlv(0xa2, tlv(0x82, "issuer")))))
	add('R', seq(seq(tlv(0xa0, tlv(0xa1, attr(kTypeCommonNameOid, 12, "issuer"))))))
	aia := seq(seq(oid(kAdCaIssuersOid)+tlv(0x86, "http://example.com/ca")) + seq(oid(kAdOcspOid)+tlv(0x86, "http://example.com/ocsp")))
	extensions := ""
	for _, x := range []struct{ id, value string }{
		{kBasicConstraintsOid, seq("\x01\x01\xff\x02\x01\x03")},
		{kKeyUsageOid, tlv(3, "\x01\x86")},
		{kExtKeyUsageOid, seq(oid(kServerAuth) + oid(kClientAuth))},
		{kSubjectAltNameOid, san},
		{kNameConstraintsOid, nc},
		{kAuthorityInfoAccessOid, aia},
		{kCertificatePoliciesOid, policies},
		{kPolicyConstraintsOid, seq(tlv(0x80, "\x01") + tlv(0x81, "\x00"))},
		{kPolicyMappingsOid, seq(seq(oid("\x2a\x01") + oid("\x2a\x02")))},
		{kInhibitAnyPolicyOid, tlv(2, "\x04")},
		{kSubjectKeyIdentifierOid, tlv(4, "ski")},
		{kAuthorityKeyIdentifierOid, seq(tlv(0x80, "aki") + tlv(0xa1, tlv(0x82, "example.com")) + tlv(0x82, "\x01"))},
	} {
		extensions += ext(x.id, true, x.value)
		for _, bad := range []string{"", null, seq(""), x.value + null} {
			add('C', fixture("\x01", subject, sig, ext(x.id, true, bad)))
		}
	}
	mutate('C', fixture("\x01", subject, sig, extensions))
	for _, s := range []string{"", "\x00", "\x00\x01", "\x80", "\xff", "\xff\xff", "\x7f", strings.Repeat("A", 21)} {
		for _, kind := range []byte{'C', 'c'} {
			add(kind, fixture(s, subject, sig, ""))
		}
	}
	for _, s := range []string{"", subject, mail, multi, rdn(attr(kTypeCommonNameOid, 19, "\xff"))} {
		for _, e := range []string{
			"",
			ext(kSubjectAltNameOid,
				false,
				san),
			ext(kSubjectAltNameOid,
				true,
				san),
			ext(kNameConstraintsOid,
				true,
				nc),
			extensions + extensions,
		} {
			add('C', fixture("\x01", s, seq(oid("\x2a\x03")), e))
		}
	}
	return cases
}

func TestParsedCertificateOwnership(t *testing.T) {
	data := []byte(fixture("A", rdn(attr(kTypeCommonNameOid, 12, "  Sample  ")), seq(oid("\x2a")), ext(kSubjectKeyIdentifierOid, false, tlv(4, "id"))))
	cert := CreateParsedCertificateFromBuffer(bytes.Clone(data), ParseCertificateOptions{}, nil)
	if cert == nil || cert.SubjectKeyIdentifier == nil || cert.SignatureAlgorithm != nil {
		t.Fatal("unknown algorithm should survive parsing")
	}
	for i := range data {
		data[i] = 0
	}
	if !bytes.Equal(*cert.SubjectKeyIdentifier, []byte("id")) || string(cert.TBS.SerialNumber) != "A" {
		t.Fatal("retained mutable input")
	}
	var v ParsedExtension
	if !ConsumeExtension(der.Input(kSubjectKeyIdentifierOid), cert.Extensions, &v) || ConsumeExtension(der.Input(kSubjectKeyIdentifierOid), cert.Extensions, &v) {
		t.Fatal("consume once")
	}
}

func TestNameCheckLimit(t *testing.T) {
	nc := CreateNameConstraintsFromPermittedSubtrees(GeneralNames{DNSNames: make([]string, 1024), PresentNameTypes: GeneralNameDNSName})
	var errors CertErrors
	nc.IsPermittedCert(nil, &GeneralNames{DNSNames: make([]string, 1025)}, &errors)
	if !errors.ContainsError(kTooManyNameConstraintChecks) {
		t.Fatal(errors.ToDebugString())
	}
}
