package cert

import (
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
	"testing"
)

func FuzzCertificateList(f *testing.F) {
	root := compiledRoots(f)[0]
	f.Add(root)
	f.Add([]byte(pki.PEMEncode(string(root), "CERTIFICATE")))
	f.Add([]byte(signedCerts(1, string(root), true)))
	f.Add([]byte(signedCerts(1, "\x30\x00", false)))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 32768 {
			t.Skip()
		}
		for _, cert := range createCertificateListFromBytes(data, formatAuto) {
			if len(cert.CertBuffers) != 1 || CreateFromDERCertChain(cert.CertBuffers) == nil {
				t.Fatal("invalid output")
			}
		}
	})
}
