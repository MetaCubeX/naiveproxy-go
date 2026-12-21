package cert

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

func fixedVerificationTime(at time.Time) func() time.Time {
	return func() time.Time { return at }
}

func verifierRunner(t *testing.T) *chromium.SingleThreadTaskRunner {
	t.Helper()
	executor := chromium.NewSingleThreadTaskExecutor()
	go executor.Run()
	runner := executor.TaskRunner()
	t.Cleanup(runner.Close)
	return runner
}

// Submit from the test goroutine. Keep immediate and pending results distinct.
func (v *Verifier) startVerification(runner *chromium.SingleThreadTaskRunner, params RequestParams,
	result *CertVerifyResult, callback func(error), now func() time.Time) (request *Request, err error) {
	runner.Call(func() { request, err = v.Verify(runner, params, result, callback, now) })
	return
}

func (v *Verifier) VerifyCachedCertificate(ctx context.Context, runner *chromium.SingleThreadTaskRunner, cert *X509Certificate, hostname string,
	ocspResponse, sctList []byte, now time.Time) (CertVerifyResult, error) {
	result := NewCertVerifyResult()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	done := make(chan error, 1)
	params := NewRequestParams(cert, hostname, ocspResponse, sctList)
	request, err := v.startVerification(runner, params, &result, func(err error) { done <- err }, fixedVerificationTime(now))
	if err == base.ERR_IO_PENDING {
		select {
		case err = <-done:
		case <-ctx.Done():
			runner.Call(request.Cancel)
			return NewCertVerifyResult(), ctx.Err()
		}
	}
	return result, err
}

func TestIncompleteVerificationNeverReportsGoodOCSP(t *testing.T) {
	runner := verifierRunner(t)
	roots, leaf := testCertificate(t, "proxy")
	v, err := NewVerifier(roots)
	if err != nil {
		t.Fatal(err)
	}
	cert := CreateFromDERCertChain([][]byte{leaf})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	check := func(result CertVerifyResult, err, want error) {
		t.Helper()
		if !errors.Is(err, want) || result.OCSPResult.ResponseStatus != pki.OCSPNotChecked ||
			result.OCSPResult.RevocationStatus != pki.OCSPUnknown {
			t.Fatalf("incomplete verification returned %v, OCSP %+v, want %v and unchecked/unknown", err, result.OCSPResult, want)
		}
	}
	result, err := v.VerifyCachedCertificate(ctx, runner, cert, "proxy.example", nil, nil, now)
	check(result, err, context.Canceled)
	result, err = v.VerifyCachedCertificate(context.Background(), runner, nil, "proxy.example", nil, nil, now)
	check(result, err, base.ERR_CERT_INVALID)
	params := NewRequestParams(cert, "proxy.example", nil, nil)
	result = NewCertVerifyResult()
	_, err = v.startVerification(runner, params, &result, nil, fixedVerificationTime(now))
	check(result, err, base.ERR_INVALID_ARGUMENT)
	done := make(chan error, 1)
	var initial CertVerifyResult
	runner.Call(func() {
		_, err = v.Verify(runner, params, &result, func(err error) { done <- err }, fixedVerificationTime(now))
		initial = result
	})
	check(initial, err, base.ERR_IO_PENDING)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestVerifyHostname(t *testing.T) {
	for _, test := range []struct {
		host, dns string
		want      bool
	}{
		{"example.org", "EXAMPLE.ORG.", true}, {"Example.ORG.", "example.org", true}, {"example.org", "*.org", false},
		{"proxy.example.org", "*.example.org", true}, {"a.b.example.org", "*.example.org", false}, {"a.example.org", "a*.example.org", false},
		{"a.co.uk", "*.co.uk", false}, {"a.b.co.uk", "*.b.co.uk", true}, {"a.blogspot.com", "*.blogspot.com", true},
		{"a.test", "*.test", false}, {"a.b.test", "*.b.test", true}, {"a.b.ck", "*.b.ck", false},
		{"a.www.ck", "*.www.ck", true}, {"a.k.city.kawasaki.jp", "*.k.city.kawasaki.jp", true},
		{"example.org", "example.org\x00.invalid", false}, {"localhost", "*", false}, {"localhost", "localhost", true},
		{"127.0.0.1", "127.0.0.1", false}, {"::1", "::1", false}, {"127.0.0.1", "*.0.0.1", false},
		{"a.example.123", "*.example.123", false}, {"a..example", "a..example", false}, {"a.-test", "a.-test", false},
		{strings.Repeat("a", 64) + ".example.org", "*.example.org", false},
	} {
		if got := VerifyHostname(test.host, []string{test.dns}, nil); got != test.want {
			t.Errorf("%q vs %q: got %v", test.host, test.dns, got)
		}
	}
	ips := []der.Input{{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}
	for _, s := range []string{"127.0.0.1", "0177.0.0.1", "127.1", "0x7f000001", "2130706433", "::1", "0:0::1"} {
		if !VerifyHostname(s, nil, ips) {
			t.Errorf("rejected %q", s)
		}
	}
	for _, s := range []string{"127.0.0.2", "[::1]", "::1%1", "::ffff:127.0.0.1", "127.0.0.1.example.org", "127.0.0.1.."} {
		if VerifyHostname(s, nil, ips) {
			t.Errorf("accepted %q", s)
		}
	}
}

func compiledRoots(t testing.TB) [][]byte {
	t.Helper()
	var data, raw bs.CBS
	data.Init(rootStore)
	var roots [][]byte
	for data.Len() != 0 {
		if !data.Skip(1) || !data.GetU8LengthPrefixed(&raw) ||
			!data.GetU16LengthPrefixed(&raw) || !data.GetU16LengthPrefixed(&raw) {
			t.Fatal("truncated root store")
		}
		if len(roots) >= len(chromeRootCertList) || !bytes.Equal(raw.Data(), chromeRootCertList[len(roots)].rootCertDER) {
			t.Fatal("generated DER slice differs from packed root store")
		}
		roots = append(roots, bytes.Clone(raw.Data()))
	}
	if len(roots) != 115 {
		t.Fatalf("Chrome v39 has %d anchors, expected 115", len(roots))
	}
	return roots
}

func TestCompiledStore(t *testing.T) {
	v, err := NewVerifier(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(GetTrustAnchorIDsFromCompiledInRootStore()) != 28 || len(getEVRootCAMetadata().policyOIDs) != 3 {
		t.Fatal("wrong trust metadata")
	}
	customPEM, customDER := testCertificate(t, "proxy")
	custom, err := NewVerifier(customPEM)
	if err != nil {
		t.Fatal(err)
	}
	customCert := parseCertificateFromBuffer(customDER, nil)
	if v.store.getTrustStore().GetTrust(customCert).IsTrustAnchor() || !custom.store.getTrustStore().GetTrust(customCert).IsTrustAnchor() {
		t.Fatal("private CA escaped the client trust store")
	}
	for _, der := range compiledRoots(t) {
		c := parseCertificateFromBuffer(der, nil)
		if c == nil || !v.store.isKnownRoot(c) || !v.store.getTrustStore().GetTrust(c).IsTrustAnchor() {
			t.Fatal("missing compiled trust anchor")
		}
		if !custom.store.getTrustStore().GetTrust(c).HasUnspecifiedTrust() {
			t.Fatal("RootCAs extended the compiled trust store instead of replacing it")
		}
	}
	for _, hashes := range [][]byte{blockedSPKIs, knownInterception} {
		for i := 0; i < len(hashes); i += 32 {
			var h [32]byte
			copy(h[:], hashes[i:])
			if !inHashList(hashes, h) {
				t.Fatalf("missing SPKI %x", h)
			}
		}
	}
	if _, err := NewVerifier([]byte("bad bundle")); err == nil {
		t.Fatal("accepted invalid trust bundle")
	}
}

func testCertificate(t *testing.T, path string) ([]byte, []byte) {
	data, err := os.ReadFile("testdata/" + path + ".pem")
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := pki.PEMDecodeSingle(string(data), "CERTIFICATE")
	if !ok {
		t.Fatal(path)
	}
	return data, []byte(raw)
}

func TestPublicRootVerificationMetadata(t *testing.T) {
	v, err := NewVerifier(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := newCertVerifyProcTrustStore(v.store, &v.additionalTrustStore)
	for _, info := range chromeRootCertList {
		cert := parseCertificateFromBuffer(info.rootCertDER, nil)
		target := createFromBuffer(info.rootCertDER, nil)
		path := &pki.CertPathBuilderResultPath{Certs: pki.ParsedCertificateList{cert}, LastCertTrust: pki.ForTrustAnchor()}
		data := getOrCreatePathBuilderDelegateData(path)
		if data != getOrCreatePathBuilderDelegateData(path) {
			t.Fatal("path delegate state was recreated")
		}
		data.scts = []signedCertificateTimestampAndStatus{{status: sctStatusOK}}
		data.ctPolicyCompliance = ctPolicyBuildNotTimely
		data.ctRequirementStatus = ctRequirementsMet
		result := NewCertVerifyResult()
		if code := assignVerifyResult(target, path, verificationDV, true, trust, &result); code != base.OK ||
			!result.IsIssuedByKnownRoot || result.CRSRootID != info.crsRootID ||
			len(result.SCTs) != 1 || result.SCTs[0].status != sctStatusOK || result.PolicyCompliance != ctPolicyBuildNotTimely ||
			result.CTRequirementStatus != ctRequirementsMet || result.CertStatus&CERT_STATUS_REV_CHECKING_ENABLED == 0 {
			t.Fatalf("metadata for root %d: code=%v result=%+v", info.crsRootID, code, result)
		}
	}
}

func TestRevocationPolicyAndDefaultCT(t *testing.T) {
	roots, leaf := testCertificate(t, "proxy")
	v, err := NewVerifier(roots)
	if err != nil {
		t.Fatal(err)
	}
	private := pki.ParsedCertificateList{parseCertificateFromBuffer(leaf, nil)}
	public := pki.ParsedCertificateList{parseCertificateFromBuffer(chromeRootCertList[0].rootCertDER, nil)}
	d := pathBuilderDelegateImpl{trustStore: newCertVerifyProcTrustStore(v.store, &v.additionalTrustStore)}
	d.flags = procVerifyDisableNetworkFetches | procVerifyRevCheckingRequiredLocalAnchors | procVerifyRevCheckingEnabled
	if p := d.chooseRevocationPolicy(private); p != noRevocationChecking() {
		t.Fatal("explicit network prohibition was overridden")
	}
	d.flags = procVerifyRevCheckingRequiredLocalAnchors | procVerifyRevCheckingEnabled
	if p := d.chooseRevocationPolicy(private); !p.checkRevocation || !p.crlAllowed || p.enforceBaselineRequirements || p.allowMissingInfo {
		t.Fatal("wrong local policy")
	}
	if p := d.chooseRevocationPolicy(public); !p.checkRevocation || p.crlAllowed || !p.enforceBaselineRequirements || !p.allowMissingInfo {
		t.Fatal("wrong public policy")
	}
	out := []signedCertificateTimestampAndStatus{{status: sctStatusOK}}
	d.ctVerifier.verify(nil, nil, []byte{1}, time.Time{}, &out)
	if len(out) != 0 || d.ctPolicyEnforcer.isCTEnabled() || d.ctPolicyEnforcer.isLogDataTimely(time.Time{}) {
		t.Fatal("default CT implementation should produce no SCTs")
	}
}

func TestPEMReplacementOwnsItsCertificates(t *testing.T) {
	a, ca := testCertificate(t, "proxy")
	b, cb := testCertificate(t, "second")
	bundle := bytes.Join([][]byte{a, b, a}, []byte("\n"))
	v, err := NewVerifier(bundle)
	if err != nil {
		t.Fatal(err)
	}
	// The caller can discard, overwrite or reuse its PEM storage.
	for i := range bundle {
		bundle[i] = 0
	}
	for _, cert := range [][]byte{ca, cb} {
		when := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
		if _, err := v.verify(context.Background(), CreateFromDERCertChain([][]byte{cert}), "proxy.example", nil, nil, procVerifyDisableNetworkFetches, fixedVerificationTime(when)); err != nil {
			t.Fatalf("verification with overwritten source PEM: %v", err)
		}
	}
	if _, err := NewVerifier([]byte{}); err == nil {
		t.Fatal("empty explicit PEM restored defaults")
	}
}

func TestVerifyIsolation(t *testing.T) {
	runner := verifierRunner(t)
	a, ca := testCertificate(t, "proxy")
	b, cb := testCertificate(t, "second")
	first, err := NewVerifier(a)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewVerifier(b)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	ctx := context.Background()
	for _, test := range []struct {
		verifier *Verifier
		cert     []byte
		name     string
		when     time.Time
		want     error
	}{
		{first, ca, "proxy.example", now, nil}, {first, cb, "proxy.example", now, base.ERR_CERT_AUTHORITY_INVALID},
		{second, cb, "proxy.example", now, nil}, {second, ca, "proxy.example", now, base.ERR_CERT_AUTHORITY_INVALID},
		{second, cb, "other.example", now, base.ERR_CERT_COMMON_NAME_INVALID},
		{first, ca, "proxy.example", now.AddDate(0, 0, 10), base.ERR_CERT_DATE_INVALID},
		{first, ca, "proxy.example", now.AddDate(0, 0, -5), base.ERR_CERT_DATE_INVALID},
		{first, ca[:30], "proxy.example", now, base.ERR_CERT_INVALID},
	} {
		result, err := test.verifier.verify(ctx, CreateFromDERCertChain([][]byte{test.cert}), test.name, nil, nil, procVerifyDisableNetworkFetches, fixedVerificationTime(test.when))
		if !errors.Is(err, test.want) {
			t.Errorf("%s expected %v, got %v (%x)", test.name, test.want, err, result.CertStatus)
		}
		if err == nil && (result.IsIssuedByKnownRoot || len(result.VerifiedCert.CertBuffers) != 2 || !bytes.Equal(result.VerifiedCert.CertBuffers[1], test.cert)) {
			t.Fatal("unexpected path")
		}
		if err == nil && (result.CRSRootID != crsRootIDPrivatelyTrustedRoot || result.PolicyCompliance != ctPolicyComplianceDetailsNotAvailable ||
			result.CTRequirementStatus != ctNotRequired || len(result.SCTs) != 0 || result.CertStatus&CERT_STATUS_REV_CHECKING_ENABLED != 0) {
			t.Fatalf("unexpected verification metadata: %+v", result)
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := first.VerifyCachedCertificate(ctx, runner, CreateFromDERCertChain([][]byte{ca}), "proxy.example", nil, nil, now); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := len(first.cache.entries); n != 1 {
		t.Fatal(n)
	}
	for _, at := range []time.Time{now.Add(-time.Second), now.Add(verificationTTL)} {
		if _, err := first.VerifyCachedCertificate(ctx, runner, CreateFromDERCertChain([][]byte{ca}), "proxy.example", nil, nil, at); err != nil {
			t.Fatal(err)
		}
		for _, entry := range first.cache.entries {
			if !entry.verificationTime.Equal(at) {
				t.Fatal("cache survived clock change")
			}
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := first.VerifyCachedCertificate(canceled, runner, CreateFromDERCertChain([][]byte{ca}), "proxy.example", nil, nil, now); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := first.VerifyCachedCertificate(ctx, runner, CreateFromDERCertChain([][]byte{ca}), "proxy.example", []byte{1}, nil, now); err != nil {
		t.Fatal(err)
	}
	if len(first.cache.entries) != 2 {
		t.Fatal("OCSP not in cache key")
	}
}

func TestRequestParamsKey(t *testing.T) {
	runner := verifierRunner(t)
	seen := map[[32]byte]bool{}
	for _, v := range []struct {
		chain           [][]byte
		host, ocsp, sct string
	}{
		{[][]byte{{1}, {2}}, "x", "", ""}, {[][]byte{{1, 2}}, "x", "", ""}, {[][]byte{{2}, {1}}, "x", "", ""},
		{[][]byte{{1}, {2}}, "y", "", ""}, {[][]byte{{1}, {2}}, "x", "a", ""}, {[][]byte{{1}, {2}}, "x", "", "a"},
	} {
		key := NewRequestParams(&X509Certificate{CertBuffers: v.chain}, v.host, []byte(v.ocsp), []byte(v.sct)).key
		if key == ([32]byte{}) || seen[key] {
			t.Fatal("missing or duplicate certificate cache key")
		}
		seen[key] = true
	}
	pem, raw := testCertificate(t, "proxy")
	v, err := NewVerifier(pem)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	for _, host := range []string{"proxy.example", "bad.example", "proxy.example"} {
		_, err := v.VerifyCachedCertificate(context.Background(), runner, CreateFromDERCertChain([][]byte{raw}), host, nil, nil, now)
		if (err == nil) != (host == "proxy.example") {
			t.Errorf("hostname %q, err %v", host, err)
		}
	}
}

func TestCertificateCacheOwnsResultContainers(t *testing.T) {
	runner := verifierRunner(t)
	roots, leaf := testCertificate(t, "proxy")
	v, err := NewVerifier(roots)
	if err != nil {
		t.Fatal(err)
	}
	peer := CreateFromDERCertChain([][]byte{leaf})
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		result, err := v.VerifyCachedCertificate(context.Background(), runner, peer, "proxy.example", nil, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		if len(result.VerifiedCert.CertBuffers) != 2 || result.VerifiedCert.CertBuffers[0] == nil ||
			len(result.PublicKeyHashes) != 2 || result.PublicKeyHashes[0] == ([32]byte{}) {
			t.Fatal("cached verification was modified by previous caller")
		}
		result.VerifiedCert.CertBuffers[0] = nil
		result.PublicKeyHashes[0] = [32]byte{}
	}
}

func TestEnforcedNameConstraints(t *testing.T) {
	hashes := [][32]byte{{0xa2, 0x2a, 0x88, 0x82, 0xba, 0x0c, 0xae, 0x9d,
		0xf2, 0xc4, 0x5b, 0x15, 0xa6, 0x1e, 0xfd, 0xfd,
		0x19, 0x6b, 0xb1, 0x09, 0x19, 0xfd, 0xac, 0x77,
		0x9b, 0xd6, 0x08, 0x66, 0xda, 0xa8, 0xd2, 0x88}}
	var subject CertPrincipal
	if !subject.ParseDistinguishedName(principalName(
		principalAttribute(3, 12, "A.EXAMPLE.COM"),
		principalAttribute(3, 12, "invalid.example.org")), pki.DefaultPrintableString) {
		t.Fatal("cannot parse subject")
	}
	if hasNameConstraintsViolation(hashes, subject.CommonName, nil, nil) ||
		!hasNameConstraintsViolation(hashes, "invalid.example.org", nil, nil) ||
		hasNameConstraintsViolation(hashes, "invalid.example.org", nil, []der.Input{{127, 0, 0, 1}}) ||
		!hasNameConstraintsViolation(hashes, subject.CommonName, []string{"example.com"}, nil) {
		t.Fatal("must use the first common name only in the absence of SANs")
	}
}

func TestANSSINameConstraints(t *testing.T) {
	hashes := [][32]byte{{}, {
		0x86, 0xc1, 0x3a, 0x34, 0x08, 0xdd, 0x1a, 0xa7,
		0x7e, 0xe8, 0xb6, 0x94, 0x7c, 0x03, 0x95, 0x87,
		0x72, 0xf5, 0x31, 0x24, 0x8c, 0x16, 0x27, 0xbe,
		0xfb, 0x2c, 0x4f, 0x4b, 0x04, 0xd0, 0x44, 0x96,
	}}
	if hasNameConstraintsViolation(hashes, "ignored.example.com", []string{"proxy.FR", "proxy.gp", "proxy.nc"}, nil) ||
		!hasNameConstraintsViolation(hashes, "proxy.fr", []string{"proxy.fr", "proxyfr.com"}, nil) ||
		!hasNameConstraintsViolation(hashes, "proxy.com", nil, nil) {
		t.Fatal("the ANSSI restriction must check every relevant SAN before falling back to the common name")
	}
}

func TestCertValidityLimits(t *testing.T) {
	for _, tc := range []struct{ start, days int64 }{
		{1773532799, 398}, {1773532800, 200}, {1805068799, 200},
		{1805068800, 100}, {1868227199, 100}, {1868227200, 47},
	} {
		var cert X509Certificate
		cert.ValidStart = tc.start
		cert.ValidExpiry = tc.start + tc.days*86400
		if hasTooLongValidity(&cert) {
			t.Fatalf("rejected %d days at %v", tc.days, tc.start)
		}
		cert.ValidExpiry++
		if !hasTooLongValidity(&cert) {
			t.Fatalf("accepted time exceeding %d days at %v", tc.days, tc.start)
		}
	}
}

func TestCertValidityCalendarEdges(t *testing.T) {
	for _, value := range []string{"99991231235959Z", "99991231235960Z"} {
		var g der.GeneralizedTime
		var cert X509Certificate
		if !der.ParseGeneralizedTime(der.Input(value), &g) || !der.GeneralizedTimeToPosixTime(g, &cert.ValidExpiry) {
			t.Fatalf("bad GeneralizedTime %q", value)
		}
		cert.ValidStart = cert.ValidExpiry
		if hasTooLongValidity(&cert) {
			t.Fatalf("rejected equal times at %s", value)
		}
		cert.ValidStart -= 47 * 86400
		if hasTooLongValidity(&cert) {
			t.Fatalf("rejected 47 days ending at %s", value)
		}
		cert.ValidStart--
		if !hasTooLongValidity(&cert) {
			t.Fatalf("accepted over 47 days ending at %s", value)
		}
	}
	for _, tc := range []struct{ start, expiry int64 }{
		{-11644473600, -11644473599}, {-11644473601, -11644473600}, {1, 0},
	} {
		var c X509Certificate
		c.ValidStart, c.ValidExpiry = tc.start, tc.expiry
		if !hasTooLongValidity(&c) {
			t.Fatalf("accepted null or reversed interval [%d,%d]", c.ValidStart, c.ValidExpiry)
		}
	}
}

func TestCertVerifyResultReset(t *testing.T) {
	r := NewCertVerifyResult()
	if r.CRSRootID != 0 {
		t.Fatalf("new result already has a root ID %d", r.CRSRootID)
	}
	r.VerifiedCert = new(X509Certificate)
	r.CertStatus = CERT_STATUS_INVALID
	r.IsIssuedByKnownRoot = true
	r.PublicKeyHashes = [][32]byte{{1}}
	r.OCSPResult = pki.OCSPVerifyResult{ResponseStatus: pki.OCSPProvided, RevocationStatus: pki.OCSPRevoked}
	r.SCTs = []signedCertificateTimestampAndStatus{{sct: new(signedCertificateTimestamp)}}
	r.PolicyCompliance = ctPolicyCompliesViaSCTs
	r.CTRequirementStatus = ctRequirementsMet
	r.CRSRootID = 42
	r.reset()
	if r.VerifiedCert != nil || r.CertStatus != 0 || r.IsIssuedByKnownRoot || len(r.PublicKeyHashes) != 0 ||
		r.OCSPResult.ResponseStatus != pki.OCSPNotChecked || r.OCSPResult.RevocationStatus != pki.OCSPUnknown ||
		len(r.SCTs) != 0 || r.PolicyCompliance != ctPolicyComplianceDetailsNotAvailable || r.CTRequirementStatus != ctNotRequired {
		t.Fatalf("incomplete Reset: %+v", r)
	}
	if r.CRSRootID != 42 {
		t.Fatalf("Reset changed crs_root_id to %d", r.CRSRootID)
	}
}
