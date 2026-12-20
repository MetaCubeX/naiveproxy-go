package pki

import (
	"crypto/sha1"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

func (t *trace) ocsp(data der.Input) {
	read := func() *ParsedCertificate {
		n := int(binary.BigEndian.Uint16(data))
		cert := ocspParseCertificate(data[2 : 2+n])
		data = data[2+n:]
		return cert
	}
	cert, issuer := read(), read()
	var req []byte
	t.flag(CreateOCSPRequest(cert, issuer, &req))
	t.dump(req)
	url, ok := CreateOCSPGetURL(cert, issuer, "http://a")
	if !ok {
		panic("URL failed")
	}
	t.text(url)
	for _, age := range []int64{-1, 0, 86400} {
		var maxAge *int64
		if age >= 0 {
			maxAge = &age
		}
		var details OCSPResponseStatus
		status := CheckOCSP(data, cert, issuer, 1767225600, maxAge, &details)
		t.num(int(status))
		t.num(int(details))
	}
}
func TestOCSPReference(t *testing.T) {
	leaf := signedCert(3, "Leaf", "Root", 3, 1, fixtureLeaf)
	root := signedCert(1, "Root", "Root", 1, 1, fixtureCA)
	delegated := signedCert(2, "Responder", "Root", 2, 1, ext(kExtKeyUsageOid, false, seq(oid(kOCSPSigning))))
	wrong := signedCert(2, "Responder", "Root", 2, 1, fixtureLeaf)
	var header []byte
	for _, c := range []string{leaf, root} {
		header = binary.BigEndian.AppendUint16(header, uint16(len(c)))
		header = append(header, c...)
	}
	var cases []pkiCase
	add := func(s string) { cases = append(cases, pkiCase{'O', der.Input(string(header) + s)}) }
	keyHash := func(id byte) string {
		var key der.Input
		if !getSubjectPublicKeyBytes(der.Input(fixtureSPKI(id)), &key) {
			t.Fatal("key")
		}
		sum := sha1.Sum(key)
		return tlv(4, string(sum[:]))
	}
	issuer := seq(rdn(attr(kTypeCommonNameOid, 12, "Root")))
	hash := sha1.Sum([]byte(issuer))
	certID := seq(seq(oid("\x2b\x0e\x03\x02\x1a")+tlv(5, "")) + tlv(4, string(hash[:])) + keyHash(1) + tlv(2, "\x03"))
	now, old, next := tlv(24, "20260101000000Z"), tlv(24, "20251231000000Z"), tlv(24, "20260102000000Z")
	good, unknown, revoked := tlv(0x80, ""), tlv(0x82, ""), tlv(0xa1, old)
	single := func(status, at, until, exts string) string {
		if until != "" {
			until = tlv(0xa0, until)
		}
		if exts != "" {
			exts = tlv(0xa1, seq(exts))
		}
		return seq(certID + status + at + until + exts)
	}
	response := func(id, produced, items, exts, cert string, key byte) string {
		if exts != "" {
			exts = tlv(0xa1, seq(exts))
		}
		data := seq(id + produced + seq(items) + exts)
		if cert != "" {
			cert = tlv(0xa0, seq(cert))
		}
		basic := seq(data + seq(oid(kOidEcdsaWithSha256)) + tlv(3, "\x00"+fixtureSign(data, key)) + cert)
		return seq(tlv(10, "\x00") + tlv(0xa0, seq(oid(kBasicOCSPResponseOid)+tlv(4, basic))))
	}
	add("")
	for i := byte(0); i <= 8; i++ {
		add(seq(tlv(10, string([]byte{i}))))
	}
	valid := single(good, old, next, "")
	bad := single(revoked, now, "", "")
	id := tlv(0xa1, issuer)
	byKey := tlv(0xa2, keyHash(1))
	byOther := tlv(0xa2, keyHash(2))
	for _, items := range []string{valid, bad, valid + bad, bad + valid, single(unknown, now, "", "") + valid, single(good, next, "", ""), single(revoked, old, now, ""), strings.Replace(valid, tlv(2, "\x03"), tlv(2, "\x02"), 1), seq(""), ""} {
		for _, produced := range []string{old, now, tlv(24, "20230101000000Z")} {
			for _, x := range []struct {
				id, cert string
				key      byte
			}{{id, "", 1}, {byKey, "", 1}, {byOther, delegated, 2}, {byOther, wrong, 2}, {byOther, root + delegated, 2}, {byKey, "", 2}} {
				add(response(x.id, produced, items, "", x.cert, x.key))
			}
		}
	}
	for i := byte(0); i < 13; i++ {
		status := tlv(0xa1, old+tlv(0xa0, tlv(10, string([]byte{i}))))
		add(response(id, now, single(status, now, next, ""), "", "", 1))
	}
	for _, exts := range []string{ext(testA, true, ""), ext(testA, false, ""), ext("\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x05", true, ""), "bad"} {
		add(response(id, now, single(revoked, now, next, exts), "", "", 1))
		add(response(id, now, valid, exts, "", 1))
	}
	original := response(id, now, bad, "", "", 1)
	for i := 0; i < len(original); i++ {
		b := []byte(original)
		b[i] ^= 0x80
		add(string(b))
		add(original[:i])
	}
	for _, check := range []struct {
		raw  string
		want OCSPRevocationStatus
	}{
		{original, OCSPRevoked}, {response(byOther, now, valid, "", delegated, 2), OCSPGood}, {response(byOther, now, bad, "", wrong, 2), OCSPUnknown},
	} {
		var details OCSPResponseStatus
		if got := CheckOCSPWithDER(der.Input(check.raw), der.Input(leaf), der.Input(root), 1767225600, nil, &details); got != check.want {
			t.Fatalf("status %d, details %d", got, details)
		}
	}
	comparePKI(t, cases, "0dc7668dd152a9320bb46ad86776c50521073fbebf14bee7b6b3dd226c564803")
}
