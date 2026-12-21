package cert

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
)

func tagged(tag byte, data string) string {
	n := len(data)
	if n < 128 {
		return string([]byte{tag, byte(n)}) + data
	}
	if n < 256 {
		return string([]byte{tag, 129, byte(n)}) + data
	}
	return string([]byte{tag, 130, byte(n >> 8), byte(n)}) + data
}
func signedCerts(version byte, certs string, ber bool) string {
	inner := tagged(2, string([]byte{version})) + "\x31\x00\x30\x00"
	if certs != "" {
		inner += tagged(0xa0, certs)
	}
	inner += "\x31\x00"
	data := "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" + tagged(0xa0, tagged(0x30, inner))
	if ber {
		return "\x30\x80" + data + "\x00\x00"
	}
	return tagged(0x30, data)
}
func certBundleCases(t *testing.T) map[string]int {
	t.Helper()
	roots := compiledRoots(t)
	a, b := string(roots[0]), string(roots[1])
	pem := func(s string) string { return pki.PEMEncode(s, "CERTIFICATE") }
	pkcs7 := signedCerts(1, a+b, false)
	return map[string]int{
		"": 0, a: 1, a + b: 0, pem(a) + pem(b): 2, pem(a) + pem("\x30\x00") + pem(b): 1, pem("\x30\x00") + pem(a): 0,
		pki.PEMEncode(a, "X509 CERTIFICATE"): 0, pkcs7: 2,
		signedCerts(0, a+b, false): 0, signedCerts(2, a+b, true): 2, signedCerts(1, a+"\x05\x00", false): 0,
		signedCerts(1, a+"\x30\x00"+b, false): 2, signedCerts(1, "", false): 0,
		pki.PEMEncode(pkcs7, "PKCS7"): 2, pem(pkcs7) + pem(a): 2,
		pem(a) + pki.PEMEncode(pkcs7, "PKCS7") + pem(b): 1,
		pki.PEMEncode(a, "PKCS7") + pem(b):              2,
	}
}
func TestCertificateList(t *testing.T) {
	for s, n := range certBundleCases(t) {
		raw := []byte(s)
		certs := createCertificateListFromBytes(raw, formatAuto)
		if len(certs) != n {
			t.Errorf("length %d: got %d certs, want %d", len(raw), len(certs), n)
			continue
		}
		v, err := createBuiltinWithChromeRootStore(raw)
		if (n > 0) != (err == nil) {
			t.Fatalf("roots %d: %v", n, err)
		}
		if n > 0 {
			for i := range raw {
				raw[i] = 0
			}
			for _, c := range certs {
				parsed := parseCertificateFromBuffer(c.CertBuffers[0], nil)
				if parsed == nil || !v.systemTrustStore.getTrustStore().GetTrust(parsed).IsTrustAnchor() {
					t.Fatal("trust anchor aliases caller's mutable buffer")
				}
			}
		}
	}
}
func TestCertificateListReference(t *testing.T) {
	ref := os.Getenv("NAIVE_TLS_X509_REFERENCE")
	if ref == "" {
		t.Skip("set NAIVE_TLS_X509_REFERENCE for Chromium and PKCS#7 differential tests")
	}
	var in, want bytes.Buffer
	var cases []string
	add := func(s string) {
		fmt.Fprintf(&in, "L%x\n", s)
		for _, c := range createCertificateListFromBytes([]byte(s), formatAuto) {
			fmt.Fprintf(&want, "%x|", sha256.Sum256(c.CertBuffers[0]))
		}
		want.WriteByte('\n')
		cases = append(cases, s)
	}
	rng := rand.New(rand.NewSource(154))
	for s := range certBundleCases(t) {
		add(s)
		if len(s) == 0 {
			continue
		}
		for i := 0; i < 36; i++ {
			b := []byte(s)
			for j := 0; j <= i%4; j++ {
				b[rng.Intn(len(b))] ^= byte(1 << rng.Intn(8))
			}
			add(string(b))
			add(s[:rng.Intn(len(s))])
		}
	}
	cmd := exec.Command(ref)
	cmd.Stdin = &in
	actual, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, want.Bytes()) {
		a, b := strings.Split(string(actual), "\n"), strings.Split(want.String(), "\n")
		for i := range a {
			if i >= len(b) || a[i] != b[i] {
				t.Fatalf("different certificate list at input %d", i)
			}
		}
		t.Fatalf("wrong number of results: %d, want %d", len(a), len(b))
	}
	t.Logf("%d Chromium FORMAT_AUTO inputs matched", len(cases))
}
