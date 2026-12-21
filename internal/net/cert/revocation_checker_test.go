package cert

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
)

func TestCheckChainRevocationUsingCRLSet(t *testing.T) {
	_, leaf := testCertificate(t, "proxy")
	_, root := testCertificate(t, "second")
	certs := pki.ParsedCertificateList{
		parseCertificateFromBuffer(leaf, nil),
		parseCertificateFromBuffer(root, nil),
	}
	certs[0].TBS.SerialNumber = []byte{0, 0, 0x81}
	issuer := sha256.Sum256(certs[1].TBS.SPKITLV)
	subject := sha256.Sum256(certs[0].TBS.SubjectTLV)
	leafHash := sha256.Sum256(certs[0].TBS.SPKITLV)
	set := crlSet{}
	check := func(want crlSetResult, bad int) {
		t.Helper()
		var errs pki.CertPathErrors
		if got := checkChainRevocationUsingCRLSet(&set, certs, &errs); got != want {
			t.Fatalf("CRL result %v, want %v", got, want)
		}
		for i := range certs {
			if errs.GetErrorsForCert(i).ContainsError(pki.ErrCertificateRevoked) != (bad == i) {
				t.Fatalf("wrong revocation status at %d", i)
			}
		}
	}
	check(crlUnknown, -1)
	set.crls = map[[32]byte][][]byte{issuer: {{0x81}}}
	check(crlRevoked, 0)
	certs[0].TBS.SerialNumber = []byte{0x81}
	check(crlUnknown, -1)
	certs[0].TBS.SerialNumber = []byte{1}
	check(crlGood, -1)
	set.notAfter = 1
	check(crlUnknown, -1)
	set.notAfter = 0
	set.limitedSubjects = map[[32]byte][][32]byte{subject: {issuer}}
	check(crlRevoked, 0)
	set.limitedSubjects[subject] = [][32]byte{issuer, leafHash}
	check(crlGood, -1)
	set.blockedSPKIs = issuer[:]
	check(crlRevoked, 1)
}

func TestOfflineCRLDistributionPoints(t *testing.T) {
	_, leaf := testCertificate(t, "proxy")
	cert := parseCertificateFromBuffer(leaf, nil)
	const oid = "\x55\x1d\x1f"
	tlv := func(tag byte, data string) string {
		return string([]byte{tag, byte(len(data))}) + data
	}
	point := func(uri, extra string) string {
		return tlv(0x30, tlv(0xa0, tlv(0xa0, tlv(0x86, uri)))+extra)
	}
	const uri = "http://proxy.example/crl"
	for _, tc := range []struct {
		points  string
		allowed bool
		want    pki.CertErrorID
	}{
		{point(uri, ""), false, pki.ErrNoRevocationMechanism},
		{point("https://proxy.example/crl", ""), true, pki.ErrNoRevocationMechanism},
		{point(uri, tlv(0xa2, tlv(0x82, "issuer.example"))), true, pki.ErrNoRevocationMechanism},
		{point(uri, tlv(0x81, "\x06\x40")), true, pki.ErrNoRevocationMechanism},
		{point(uri, "") + tlv(0x30, ""), true, pki.ErrNoRevocationMechanism},
		{point(uri, ""), true, pki.ErrUnableToCheckRevocation},
		{point("invalid", "") + point(uri, ""), true, pki.ErrUnableToCheckRevocation},
	} {
		cert.Extensions[oid] = pki.ParsedExtension{OID: []byte(oid), Value: []byte(tlv(0x30, tc.points))}
		policy := revocationPolicy{checkRevocation: true, crlAllowed: tc.allowed}
		var errs pki.CertErrors
		if checkCertRevocation(pki.ParsedCertificateList{cert}, 0, policy, time.Time{}, nil, nil, time.Unix(0, 0), &errs, nil) ||
			!errs.ContainsError(tc.want) {
			t.Fatalf("points %x allowed %t, want %v", tc.points, tc.allowed, tc.want)
		}
	}
}

func TestRevocationChecksStapleBeforePolicyAndDeadline(t *testing.T) {
	_, leaf := testCertificate(t, "proxy")
	_, issuer := testCertificate(t, "second")
	certs := pki.ParsedCertificateList{
		parseCertificateFromBuffer(leaf, nil),
		parseCertificateFromBuffer(issuer, nil),
	}
	deadline := time.Unix(1, 0)
	now := time.Unix(2, 0)
	certs[0].HasAuthorityInfoAccess = true
	certs[0].OCSPURIs = []string{"https://proxy.example/ocsp", "http://proxy.example/ocsp"}
	for _, checkRevocation := range []bool{false, true} {
		var errs pki.CertPathErrors
		var result pki.OCSPVerifyResult
		policy := revocationPolicy{checkRevocation: checkRevocation}
		checkValidatedChainRevocation(certs, policy, deadline, []byte{1}, now, &errs, &result)
		if result.ResponseStatus != pki.OCSPParseResponseError || result.RevocationStatus != pki.OCSPUnknown {
			t.Fatalf("staple suppressed by policy or deadline: %+v", result)
		}
		if errs.ContainsHighSeverityErrors() != checkRevocation ||
			errs.GetErrorsForCert(0).ContainsError(pki.ErrUnableToCheckRevocation) != checkRevocation {
			t.Fatalf("unexpected offline result for check_revocation=%t", checkRevocation)
		}
	}
}
