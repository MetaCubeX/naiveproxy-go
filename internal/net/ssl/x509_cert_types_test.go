package ssl

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"time"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/quic/crypto"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

// Issue a leaf with a valid DNS SAN and signature, but with an OCTET STRING
// in the CN. BoringSSL's path builder keeps this attribute as raw DER.
// Chromium requires the leaf's CN to decode as a string first.
func signedBadPrincipal(t *testing.T) (root, leaf []byte) {
	t.Helper()
	data, err := os.ReadFile("../cert/testdata/proxy.pem")
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := pki.PEMDecodeSingle(string(data), "CERTIFICATE")
	if !ok {
		t.Fatal("missing fixture")
	}
	c := pki.CreateParsedCertificateFromBuffer([]byte(raw), pki.ParseCertificateOptions{}, nil)
	if c == nil {
		t.Fatal("bad fixture")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := elliptic.Marshal(key.Curve, key.X, key.Y)
	spki := c.TBS.SPKITLV
	copy(spki[len(spki)-len(pub):], pub)
	sign := func() []byte {
		digest := sha256.Sum256(c.TbsCertificateTLV)
		sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		var out, seq, bits bs.CBB
		if !out.Init(512) || !out.AddASN1(&seq, bs.Sequence) || !seq.AddBytes(c.TbsCertificateTLV) || !seq.AddBytes(c.SignatureAlgorithmTLV) || !seq.AddASN1(&bits, bs.BitString) || !bits.AddU8(0) || !bits.AddBytes(sig) || !out.Flush() {
			t.Fatal("encoding failure")
		}
		return out.Data()
	}
	root = sign()
	name := c.TBS.SubjectTLV
	i := bytes.Index(name, []byte{6, 3, 0x55, 4, 3, 12})
	if i < 0 {
		t.Fatal("missing CN")
	}
	name[i+5] = 4
	c.TBS.SerialNumber[len(c.TBS.SerialNumber)-1] ^= 1
	return root, sign()
}

func TestCertificateEntryBeforeVerify(t *testing.T) {
	runner := newProofRunner(t)
	root, bad := signedBadPrincipal(t)
	v, err := cert.NewVerifier(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	const host = "proxy.example"
	// Pass the raw chain directly to the verifier to isolate the entry check.
	done := make(chan error, 1)
	runner.Call(func() {
		params := cert.NewRequestParams(&cert.X509Certificate{CertBuffers: [][]byte{bad}}, host, cert.VerifyDisableNetworkFetches, nil, nil)
		_, err = v.Verify(runner, params, new(cert.CertVerifyResult), func(err error) { done <- err }, func() time.Time { return now })
	})
	if err != base.ERR_IO_PENDING {
		t.Fatalf("cache miss: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("certificate must pass ordinary signature, name and trust checks: %v", err)
	}
	client := NewClientContext(NewNaiveConfigService(), v, NewClientSessionCache())
	client.Runner = runner
	client.certificateTime = func() time.Time { return now }
	socket := client.tlsConfig(nil, host, 443, false)
	tcp := socket.verifyCert
	quic := crypto.NewProofVerifierChromium(client.certVerifier, map[string]struct{}{host: {}}, client.certificateTime)
	for _, chain := range [][][]byte{nil, {{1}}, {bad}} {
		if err := tcp(ctx, chain); !errors.Is(err, base.ERR_SSL_SERVER_CERT_BAD_FORMAT) {
			t.Fatalf("TCP result: %v", err)
		}
		want := "Failed to create certificate chain"
		if len(chain) == 0 {
			want += ". Certs are empty."
		}
		if err := waitForProof(runner, quic, host, ctx, chain, nil, nil); !errors.Is(err, base.ERR_CERT_INVALID) || err.Error() != want {
			t.Fatalf("QUIC result: %v", err)
		}
	}
	// A malformed extra issuer must not invalidate a good leaf at this stage.
	// Wait for the QUIC callback to populate the shared verification
	// cache. TCP then verifies inline on the same sequence.
	if err := waitForProof(runner, quic, host, ctx, [][]byte{root, {1}}, nil, nil); err != nil {
		t.Fatalf("QUIC intermediate: %v", err)
	}
	runner.Call(func() { err = tcp(ctx, [][]byte{root, {1}}) })
	if err != nil {
		t.Fatalf("TCP intermediate: %v", err)
	}
	if socket.certVerifierRequest != nil || socket.certVerificationResult != certVerifyPending {
		t.Fatal("synchronous verification retained state after returning its result")
	}
	if socket.serverCert == nil || len(socket.serverCert.CertBuffers) != 2 || &socket.serverCert.CertBuffers[0][0] != &root[0] {
		t.Fatal("the socket must retain the peer's original immutable buffers")
	}
	// The self-signed target occupies the leaf and trust anchor positions.
	// The verifier replaces the malformed issuer only in the selected chain.
	result := &socket.serverCertVerifyResult
	if result.VerifiedCert == nil || len(result.VerifiedCert.CertBuffers) != 2 ||
		!bytes.Equal(result.VerifiedCert.CertBuffers[1], root) || cert.IsCertStatusError(result.CertStatus) ||
		!bytes.Equal(socket.serverCert.CertBuffers[1], []byte{1}) {
		t.Fatal("lost the original or verified chain on a synchronous cache hit")
	}
}

func TestDisconnectDuringSharedVerification(t *testing.T) {
	runner := newProofRunner(t)
	root, _ := signedBadPrincipal(t)
	verifier, err := cert.NewVerifier(root)
	if err != nil {
		t.Fatal(err)
	}
	const host = "proxy.example"
	client := NewClientContext(NewNaiveConfigService(), verifier, NewClientSessionCache())
	client.Runner = runner
	client.certificateTime = func() time.Time { return time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC) }
	cfg := crypto.NewProofVerifierChromium(client.certVerifier, map[string]struct{}{host: {}}, client.certificateTime)
	ctx := context.Background()
	done := make(chan error, 1)
	runner.Call(func() {
		// Both requests join the job before its worker reply can run.
		tcp := client.tlsConfig(nil, host, 443, false)
		if rv := tcp.verifyCert(ctx, [][]byte{root}); rv != bssl.ErrWantCertificateVerify || tcp.certVerifierRequest == nil {
			t.Errorf("TLS verification: %v", rv)
		}
		request := tcp.certVerifierRequest
		if rv := tcp.verifyCert(ctx, [][]byte{root}); rv != bssl.ErrWantCertificateVerify || tcp.certVerifierRequest != request || tcp.certVerificationResult != base.ERR_IO_PENDING {
			t.Errorf("BIO retry did not resume the pending verification: %v", rv)
		}
		vc := qcrypto.ProofVerifyContext{CertVerifyFlags: cert.VerifyDisableNetworkFetches, Runner: runner}
		_, rv := cfg.VerifyCertChain(ctx, host, 443, [][]byte{root}, nil, nil, &vc, nil, func(err error) { done <- err })
		if rv != base.ERR_IO_PENDING {
			t.Errorf("QUIC verification: %v", rv)
		}
		_ = tcp.Conn.Close()
		if tcp.certVerifierRequest != nil {
			t.Error("disconnected socket retained its request")
		}
	})
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("disconnect canceled another verification request")
	}
}

func TestQUICProofVerifierForcedOrigin(t *testing.T) {
	runner := newProofRunner(t)
	root, _ := signedBadPrincipal(t)
	v, err := cert.NewVerifier(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	const host = "proxy.example"
	certificateTime := func() time.Time { return now }
	for _, tc := range []struct {
		forced []string
		name   string
		want   base.NetError
	}{
		{[]string{host}, host, base.OK},
		{[]string{""}, host, base.OK},
		{[]string{"other.example", host, host}, host, base.OK},
		{nil, host, base.ERR_QUIC_CERT_ROOT_NOT_KNOWN},
		{[]string{"other.example"}, host, base.ERR_QUIC_CERT_ROOT_NOT_KNOWN},
		{[]string{"other.example"}, "other.example", base.ERR_CERT_COMMON_NAME_INVALID},
		{[]string{""}, "other.example", base.ERR_CERT_COMMON_NAME_INVALID},
	} {
		allowedHosts := make(map[string]struct{}, len(tc.forced))
		for _, hostname := range tc.forced {
			allowedHosts[hostname] = struct{}{}
		}
		cfg := crypto.NewProofVerifierChromium(v, allowedHosts, certificateTime)
		err := waitForProof(runner, cfg, tc.name, ctx, [][]byte{root}, nil, nil)
		if tc.want == base.OK {
			if err != nil {
				t.Fatal(err)
			}
		} else if !errors.Is(err, tc.want) || err.Error() != "Failed to verify certificate chain: "+tc.want.Error() {
			t.Fatalf("forced=%q name=%q: got %v want %v", tc.forced, tc.name, err, tc.want)
		}
		// The underlying certificate is already cached. The forced-origin
		// exception still belongs to this particular proof verifier.
		cached := startProof(runner, cfg, tc.name, ctx, [][]byte{root}, nil, nil, func(error) {
			t.Error("cached result unexpectedly completed asynchronously")
		})
		if (err == nil) != (cached == nil) || cached != nil && cached.Error() != err.Error() {
			t.Fatalf("forced=%q name=%q: async result %v, want %v", tc.forced, tc.name, cached, err)
		}
	}
}

func TestQUICProofVerifierCallback(t *testing.T) {
	runner := newProofRunner(t)
	root, _ := signedBadPrincipal(t)
	v, err := cert.NewVerifier(root)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	certificateTime := func() time.Time { return now }
	for _, host := range []string{"proxy.example", "other.example"} {
		cfg := crypto.NewProofVerifierChromium(v, map[string]struct{}{host: {}}, certificateTime)
		done := make(chan error, 2)
		callback := func(err error) { done <- err }
		der := bytes.Clone(root)
		if err := startProof(runner, cfg, host, context.Background(), [][]byte{der}, nil, nil, nil); err != base.ERR_INVALID_ARGUMENT {
			t.Fatalf("missing proof callback: %v", err)
		}
		ocsp, scts := []byte{1, 2}, []byte{3, 4}
		err := startProof(runner, cfg, host, context.Background(), [][]byte{der}, ocsp, scts, callback)
		if err != base.ERR_IO_PENDING {
			t.Fatalf("cache miss: %v", err)
		}
		der[0], ocsp[0], scts[0] = 0, 0, 0
		var result error
		select {
		case result = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("certificate verification did not resume")
		}
		if host == "proxy.example" && result != nil || host != "proxy.example" && !errors.Is(result, base.ERR_CERT_COMMON_NAME_INVALID) {
			t.Fatalf("proof: %v", result)
		}
		err = startProof(runner, cfg, host, context.Background(), [][]byte{root}, []byte{1, 2}, []byte{3, 4}, callback)
		if (err == nil) != (result == nil) || err != nil && err.Error() != result.Error() || len(done) != 0 {
			t.Fatalf("cache hit: %v, callback: %v", err, result)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err = startProof(runner, cfg, host, ctx, [][]byte{root}, nil, nil, callback); !errors.Is(err, context.Canceled) || len(done) != 0 {
			t.Fatal("canceled request")
		}
	}
}
