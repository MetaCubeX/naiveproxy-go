package ssl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/hpke"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
)

func cbsForTest(b []byte) bs.CBS {
	var c bs.CBS
	c.Init(b)
	return c
}

func joined(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
func u16(v uint16) []byte           { return binary.BigEndian.AppendUint16(nil, v) }
func prefixed16(parts ...[]byte) []byte {
	in := joined(parts...)
	return append(u16(uint16(len(in))), in...)
}

func prefixed24(parts ...[]byte) []byte {
	in := joined(parts...)
	n := len(in)
	return append([]byte{byte(n >> 16), byte(n >> 8), byte(n)}, in...)
}

func extForTest(typ uint16, body ...[]byte) []byte { return append(u16(typ), prefixed16(body...)...) }
func alpnForTest(proto string) []byte {
	return extForTest(extALPN, prefixed16(append([]byte{byte(len(proto))}, proto...)))
}

func handshakeMessage(typ byte, body ...[]byte) []byte {
	return append([]byte{typ}, prefixed24(body...)...)
}

func extHandshake(version uint16) *handshake {
	c := testClientConnection(&testOptions{LegacyServerConnect: true, Config: Config{
		EnableSCT: true, EnableOCSP: true, EnableECHGrease: true, UseNewALPSCodepoint: true,
		RequestedTrustAnchors: []byte{1, 9},
	}}, nil, nil)
	c.config.SetALPNProtos([]byte("\x02h2\x08http/1.1"))
	c.config.AddApplicationSettings("h2", []byte{1, 2})
	c.version = version
	h := c.hs
	h.ctx = context.Background()
	h.minVersion, h.maxVersion = TLS12, TLS13
	h.getNewSession()
	h.newCipher = GetCipherByValue(0xc02f)
	if version == TLS13 {
		h.newCipher = GetCipherByValue(0x1301)
	}
	for _, ext := range []uint16{extServerName, extStatusRequest, extSupportedGroups, extECPointFormats, extALPN, extSCT, extALPS, extExtendedMasterSecret, extCertCompression, extSessionTicket, extTrustAnchors, extECH, extRenegotiate} {
		h.extensionsSent |= 1 << extensionFind(ext)
	}
	return h
}

func TestNoTicketOption(t *testing.T) {
	for _, version := range []uint16{TLS12, TLS13} {
		c := testClientConnection(earlyConfig(), nil, nil)
		c.SetOptions(SSL_OP_NO_TICKET)
		s := testPSK()
		s.isQUIC = false
		if version == TLS12 {
			s.sslVersion = TLS12
			s.cipher = GetCipherByValue(0xc02f)
		}
		c.SetSession(s)
		if wait, err := c.hs.doStartConnect(); wait != hsFlush || err != nil {
			t.Fatalf("%x: ClientHello: %v, %v", version, wait, err)
		}
		if c.hs.extensionsSent&(1<<extensionFind(extSessionTicket)) != 0 {
			t.Errorf("%x: sent session_ticket with SSL_OP_NO_TICKET", version)
		}
		// TLS 1.3 offers the session as a PSK, independent of RFC 5077.
		if (c.session != nil) != (version == TLS13) {
			t.Errorf("%x: unexpected session retention", version)
		}
	}
}

func TestServerHelloExtensions(t *testing.T) {
	alpn := alpnForTest("h2")
	alps := extForTest(extALPS, []byte{3, 4})
	status := extForTest(extStatusRequest)
	sct := extForTest(extSCT, prefixed16(prefixed16([]byte{0x88})))
	anchors := extForTest(extTrustAnchors, prefixed16([]byte{1, 42}))
	for _, tc := range []struct {
		name    string
		version uint16
		data    []byte
		alert   byte
	}{
		{"truncated", TLS13, []byte{0, 0, 0}, SSL_AD_DECODE_ERROR},
		{"duplicate", TLS13, joined(alpn, alpn), SSL_AD_DECODE_ERROR},
		{"unknown", TLS13, extForTest(0x7a7a), SSL_AD_UNSUPPORTED_EXTENSION},
		{"unsolicited", TLS13, extForTest(extALPSOld), SSL_AD_UNSUPPORTED_EXTENSION},
		{"bad-sni", TLS13, extForTest(extServerName, []byte{0}), SSL_AD_DECODE_ERROR},
		{"empty-alpn", TLS13, alpnForTest(""), SSL_AD_DECODE_ERROR},
		{"unadvertised-protocol", TLS13, alpnForTest("h3"), SSL_AD_ILLEGAL_PARAMETER},
		{"more-than-one-protocol", TLS13, extForTest(extALPN, prefixed16([]byte{2, 'h', '2', 2, 'h', '3'})), SSL_AD_DECODE_ERROR},
		{"alps-without-alpn", TLS13, alps, SSL_AD_ILLEGAL_PARAMETER},
		{"alps-unconfigured-protocol", TLS13, joined(alps, alpnForTest("http/1.1")), SSL_AD_ILLEGAL_PARAMETER},
		{"alps-in-tls12", TLS12, joined(alpn, alps), SSL_AD_UNSUPPORTED_EXTENSION},
		{"status-in-tls13", TLS13, status, SSL_AD_DECODE_ERROR},
		{"sct-in-tls13", TLS13, sct, SSL_AD_DECODE_ERROR},
		{"empty-sct-list", TLS12, extForTest(extSCT, []byte{0, 0}), SSL_AD_DECODE_ERROR},
		{"invalid-sct-list", TLS12, extForTest(extSCT, prefixed16([]byte{0, 1})), SSL_AD_DECODE_ERROR},
		{"empty-sct", TLS12, extForTest(extSCT, prefixed16([]byte{0, 0})), SSL_AD_DECODE_ERROR},
		{"anchors-in-tls12", TLS12, anchors, SSL_AD_UNSUPPORTED_EXTENSION},
		{"empty-anchors", TLS13, extForTest(extTrustAnchors, []byte{0, 0}), SSL_AD_DECODE_ERROR},
		{"empty-anchor-id", TLS13, extForTest(extTrustAnchors, []byte{0, 1, 0}), SSL_AD_DECODE_ERROR},
		{"nonempty-ems", TLS12, extForTest(extExtendedMasterSecret, []byte{0}), SSL_AD_DECODE_ERROR},
		{"ems-in-tls13", TLS13, extForTest(extExtendedMasterSecret), SSL_AD_DECODE_ERROR},
		{"bad-ticket", TLS12, extForTest(extSessionTicket, []byte{1}), SSL_AD_DECODE_ERROR},
		{"reserved-ticket", TLS13, extForTest(extSessionTicket), SSL_AD_DECODE_ERROR},
		{"no-uncompressed-point", TLS12, extForTest(extECPointFormats, []byte{1, 1}), SSL_AD_ILLEGAL_PARAMETER},
		{"bad-format-vector", TLS12, extForTest(extECPointFormats, []byte{2, 0}), SSL_AD_DECODE_ERROR},
		{"unexpected-compression", TLS13, extForTest(extCertCompression), SSL_AD_DECODE_ERROR},
		{"unexpected-renegotiation", TLS13, extForTest(extRenegotiate, []byte{0}), SSL_AD_ILLEGAL_PARAMETER},
		{"insecure-renegotiation", TLS12, extForTest(extRenegotiate, []byte{1, 0}), SSL_AD_HANDSHAKE_FAILURE},
		{"malformed-renegotiation", TLS12, extForTest(extRenegotiate, []byte{1}), SSL_AD_ILLEGAL_PARAMETER},
		{"ech-retry-in-tls12", TLS12, extForTest(extECH, []byte{0, 0}), SSL_AD_UNSUPPORTED_EXTENSION},
		{"bad-ech-retry", TLS13, extForTest(extECH, []byte{0, 0}), SSL_AD_DECODE_ERROR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := extHandshake(tc.version)
			expectAlert(t, h.parseServerHelloExtensions(cbsForTest(tc.data)), tc.alert)
		})
	}
	h := extHandshake(TLS13)
	if err := h.parseServerHelloExtensions(cbsForTest(joined(alps, anchors, alpn))); err != nil {
		t.Fatal(err)
	}
	if h.ssl.alpnSelected != "h2" || !h.newSession.hasApplicationSettings || !bytes.Equal(h.newSession.localApplicationSettings, []byte{1, 2}) || !bytes.Equal(h.newSession.peerApplicationSettings, []byte{3, 4}) || !bytes.Equal(h.peerAvailableTrustAnchors, []byte{1, 42}) {
		t.Fatal("lost ALPS or trust anchor settings")
	}
	h = extHandshake(TLS12)
	ems, ticket := extForTest(extExtendedMasterSecret), extForTest(extSessionTicket)
	if err := h.parseServerHelloExtensions(cbsForTest(joined(ems, ticket, status, sct, extForTest(extRenegotiate, []byte{0})))); err != nil {
		t.Fatal(err)
	}
	if !h.ticketExpected || !h.extendedMasterSecret || !h.certificateStatusExpected || !h.ssl.sendConnectionBinding || !bytes.Equal(h.newSession.signedCertTimestampList, sct[4:]) {
		t.Fatal("lost TLS 1.2 settings")
	}
	h = extHandshake(TLS12)
	h.ssl.ClearOptions(SSL_OP_LEGACY_SERVER_CONNECT)
	expectAlert(t, h.parseServerHelloExtensions(cbsForTest(nil)), SSL_AD_HANDSHAKE_FAILURE)
}

func TestECHRetryConfigList(t *testing.T) {
	for _, name := range []string{"localhost", "proxy.example", "a-1.Example", "a.0xq", strings.Repeat("a", 63) + ".test"} {
		if !isValidECHPublicName([]byte(name)) {
			t.Fatalf("rejected %q", name)
		}
	}
	for _, name := range []string{"", "localhost.", ".example", "bad..name", "-x.example", "x-.example", "1.0x", "1.0xff", "1.234", "x_1.a", strings.Repeat("a", 64) + ".test"} {
		if isValidECHPublicName([]byte(name)) {
			t.Fatalf("accepted %q", name)
		}
	}
	config := func(name string, ext []byte) []byte {
		return extForTest(extECH, []byte{3, 0, 32}, prefixed16([]byte{0}), prefixed16([]byte{0, 1, 0, 1}), []byte{0, byte(len(name))}, []byte(name), prefixed16(ext))
	}
	good := config("proxy.example", extForTest(1))
	for _, tc := range []struct {
		raw                         []byte
		allMandatory, wantSupported bool
	}{
		{good, false, true},
		{good, true, false},
		{config("proxy.example", nil), true, true},
		{config("proxy.example", extForTest(0x8001)), false, false},
		{config("1.2.3.4", nil), false, false},
		{extForTest(0xee1), false, false},
	} {
		input := joined(bytes.Clone(tc.raw), good)
		cbs := cbsForTest(input)
		var out echConfig
		supported := !tc.wantSupported
		if err := parseECHConfig(&cbs, &out, &supported, tc.allMandatory); err != nil || supported != tc.wantSupported || !bytes.Equal(cbs.Data(), good) {
			t.Fatalf("ECHConfig %x: support=%v, left=%x", tc.raw, supported, cbs.Data())
		}
		if supported {
			for i := range input {
				input[i] = 0
			}
			if !bytes.Equal(out.raw, tc.raw) || string(out.publicName) != "proxy.example" || !bytes.Equal(out.publicKey, []byte{0}) || !bytes.Equal(out.cipherSuites, []byte{0, 1, 0, 1}) || out.kemID != 32 || out.configID != 3 || out.maximumNameLength != 0 {
				t.Fatal("lost ECHConfig data")
			}
		}
	}
	for _, list := range [][]byte{prefixed16(good), prefixed16(extForTest(0xee1)), prefixed16(config("1.2.3.4", nil), good)} {
		if ok, err := isValidECHConfigList(cbsForTest(list)); !ok || err != nil {
			t.Fatalf("rejected config %x", list)
		}
	}
	for _, list := range [][]byte{nil, prefixed16(), prefixed16(good[:len(good)-1]), prefixed16(config("proxy.example", []byte{1})), prefixed16(extForTest(extECH)), prefixed16(config("", nil))} {
		if ok, _ := isValidECHConfigList(cbsForTest(list)); ok {
			t.Fatalf("accepted config %x", list)
		}
	}
}

func TestECHCipherSuiteSelection(t *testing.T) {
	// Ignore unsupported KDFs and AEADs, choose the first common pair, and
	// only publish the result after parsing the entire vector.
	suites := []byte{0, 2, 0, 1, 0, 1, 0, 4, 0, 1, 0, 2, 0, 1, 0, 3}
	for _, tc := range []struct {
		list  []byte
		noAES bool
		want  uint16
	}{
		{suites, false, 2},
		{suites, true, 3},
		{suites[:12], true, 2},
		{suites[:8], true, 0},
		{suites[:15], false, 0},
	} {
		var kdf *hpke.KDF
		var aead *hpke.AEAD
		ok := selectECHCipherSuite(&kdf, &aead, tc.list, tc.noAES)
		if ok != (tc.want != 0) || ok && (kdf != hpke.HKDFSHA256() || aead == nil || aead.ID() != tc.want) ||
			!ok && (kdf != nil || aead != nil) {
			t.Fatalf("suites=%x noAES=%v: ok=%v kdf=%v aead=%v", tc.list, tc.noAES, ok, kdf, aead)
		}
	}
}

func TestECHClientHello(t *testing.T) {
	const privateName, publicName = "private.example", "cover.example"
	c := testClientConnection(&testOptions{ServerName: privateName, Now: earlyConfig().Now}, nil, nil)
	c.config.RejectUnusableECHConfig = true
	c.config.EnableECHGrease = true
	session := testPSK()
	session.isQUIC = false
	session.ticket = []byte("private resumption ticket")
	c.SetSession(session)

	// Skip a newer, unsupported version before the usable X25519 config.
	key := [32]byte{9}
	list := prefixed16(extForTest(0xee1), extForTest(extECH, []byte{3, 0, 32},
		prefixed16(key[:]), prefixed16([]byte{0, 1, 0, 1}), []byte{64, byte(len(publicName))}, []byte(publicName), prefixed16()))
	if !c.config.SetECHConfigList(list) {
		t.Fatal("invalid ECHConfigList")
	}
	list[0]++ // SSL_set1_ech_config_list owns its copy.
	if wait, err := c.hs.doStartConnect(); err != nil || wait != hsFlush {
		t.Fatalf("ClientHello: %v, %v", wait, err)
	}
	inner, outer := c.hs.innerTranscript.buffer, c.hs.transcript.buffer
	if !bytes.Contains(outer, []byte(publicName)) || bytes.Contains(inner, []byte(publicName)) {
		t.Fatal("public name must only appear in ClientHelloOuter")
	}
	for _, secret := range [][]byte{[]byte(privateName), session.ticket, c.hs.innerClientRandom[:]} {
		if !bytes.Contains(inner, secret) || bytes.Contains(outer, secret) {
			t.Fatal("private value must only appear in ClientHelloInner")
		}
	}
}

func TestStrictECHUnusableConfig(t *testing.T) {
	for _, version := range []uint16{TLS12, TLS13} {
		c := testClientConnection(&testOptions{ServerName: "private.example"}, nil, nil)
		c.config.EnableECHGrease = true
		c.config.RejectUnusableECHConfig = true
		if c.config.SetMaxProtoVersion(version) != nil || !c.config.SetECHConfigList(prefixed16(extForTest(0xee1))) {
			t.Fatal("unsupported ECH version must still parse")
		}
		wait, err := c.hs.doStartConnect()
		if wait != hsError || !errors.Is(err, SSL_R_UNUSABLE_ECH_CONFIG_LIST) || len(c.pendingFlight) != 0 {
			t.Fatalf("version %x: wait=%v, err=%v, flight=%d", version, wait, err, len(c.pendingFlight))
		}
	}
}

func testCertificate(t *testing.T) []byte {
	t.Helper()
	pem, err := os.ReadFile("../../net/cert/testdata/proxy.pem")
	if err != nil {
		t.Fatal(err)
	}
	data, ok := pki.PEMDecodeSingle(string(pem), "CERTIFICATE")
	if !ok {
		t.Fatal("invalid certificate fixture")
	}
	return []byte(data)
}

func TestCertificateDecodeReasons(t *testing.T) {
	for _, tc := range []struct {
		name         string
		leaf         []byte
		tls12, tls13 Reason
	}{
		{"length", nil, SSL_R_CERT_LENGTH_MISMATCH, SSL_R_CERT_LENGTH_MISMATCH},
		{"certificate", []byte{0x30, 0}, SSL_R_CANNOT_PARSE_LEAF_CERT, SSL_R_CANNOT_PARSE_LEAF_CERT},
		{"subjectPublicKeyInfo", leafWithSPKI(ed25519SPKI(31, 0)), 0, SSL_R_DECODE_ERROR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certs := cbsForTest(prefixed24(prefixed24(tc.leaf)))
			err12 := extHandshake(TLS12).parseCertChain(new(byte), &certs)
			msg := messageForTest(mtCertificate, joined([]byte{0}, prefixed24(prefixed24(tc.leaf), prefixed16()))...)
			err13 := extHandshake(TLS13).processCertificate(msg)
			expectAlert(t, err12, SSL_AD_DECODE_ERROR)
			expectAlert(t, err13, SSL_AD_DECODE_ERROR)
			var reason12, reason13 Reason
			errors.As(err12, &reason12)
			errors.As(err13, &reason13)
			if reason12 != tc.tls12 || reason13 != tc.tls13 {
				t.Fatalf("first SSL reason TLS 1.2 %d, TLS 1.3 %d", reason12, reason13)
			}
			if errors.Is(err12, SSL_R_DECODE_ERROR) || errors.Is(err13, SSL_R_DECODE_ERROR) != (len(tc.leaf) != 0) {
				t.Fatalf("trailing decode error TLS 1.2 %v, TLS 1.3 %v", err12, err13)
			}
		})
	}
}

func TestTLS13CertificateExtensions(t *testing.T) {
	leaf := testCertificate(t)
	ocsp := extForTest(extStatusRequest, []byte{1}, prefixed24([]byte{42, 34}))
	sct := extForTest(extSCT, prefixed16(prefixed16([]byte{1, 2, 3})))
	anchor := extForTest(extTrustAnchors)
	entry := func(ext ...[]byte) []byte { return joined(prefixed24(leaf), prefixed16(ext...)) }
	cert := func(entries ...[]byte) message {
		return messageForTest(mtCertificate, joined([]byte{0}, prefixed24(entries...))...)
	}
	h := extHandshake(TLS13)
	msg := cert(entry(ocsp, sct, anchor), entry(ocsp, sct))
	if err := h.processCertificate(msg); err != nil {
		t.Fatal(err)
	}
	for i := range msg.body.Data() {
		msg.body.Data()[i] = 0
	}
	if len(h.newSession.certs) != 2 || !bytes.Equal(h.newSession.certs[0], leaf) || !bytes.Equal(h.newSession.ocspResponse, []byte{42, 34}) || !bytes.Equal(h.newSession.signedCertTimestampList, sct[4:]) || !h.ssl.PeerMatchedTrustAnchor() {
		t.Fatal("lost certificate extension data")
	}
	h.ssl.hs = nil
	if h.ssl.PeerMatchedTrustAnchor() {
		t.Fatal("stale trust anchor match after the handshake")
	}
	for _, tc := range []struct {
		name  string
		m     message
		alert byte
	}{
		{"empty-chain", cert(), SSL_AD_CERTIFICATE_REQUIRED},
		{"bad-context", messageForTest(mtCertificate, 1, 0, 0, 0, 0), SSL_AD_DECODE_ERROR},
		{"empty-cert", cert([]byte{0, 0, 0, 0, 0}), SSL_AD_DECODE_ERROR},
		{"invalid-der", cert([]byte{0, 0, 1, 33, 0, 0}), SSL_AD_DECODE_ERROR},
		{"unknown", cert(entry(extForTest(0x9999))), SSL_AD_UNSUPPORTED_EXTENSION},
		{"duplicate", cert(entry(ocsp, ocsp)), SSL_AD_ILLEGAL_PARAMETER},
		{"wrong-status", cert(entry(extForTest(extStatusRequest, []byte{2, 0, 0, 1, 2}))), SSL_AD_DECODE_ERROR},
		{"empty-status", cert(entry(extForTest(extStatusRequest, []byte{1, 0, 0, 0}))), SSL_AD_DECODE_ERROR},
		{"empty-sct", cert(entry(extForTest(extSCT, []byte{0, 0}))), SSL_AD_DECODE_ERROR},
		{"intermediate-anchor", cert(entry(), entry(anchor)), SSL_AD_UNSUPPORTED_EXTENSION},
		{"anchor-with-value", cert(entry(extForTest(extTrustAnchors, []byte{1}))), SSL_AD_DECODE_ERROR},
	} {
		t.Run(tc.name, func(t *testing.T) { expectAlert(t, extHandshake(TLS13).processCertificate(tc.m), tc.alert) })
	}
	for _, ext := range [][]byte{ocsp, sct, anchor} {
		h := extHandshake(TLS13)
		h.config.EnableOCSP, h.config.EnableSCT, h.config.RequestedTrustAnchors = false, false, nil
		expectAlert(t, h.processCertificate(cert(entry(ext))), SSL_AD_UNSUPPORTED_EXTENSION)
	}
}

func TestCompressedCertificateLimits(t *testing.T) {
	h := extHandshake(TLS13)
	calls := 0
	h.ssl.ctx.CertCompression = []CertCompression{{ID: CertCompressionBrotli, Decompress: func(n int, in []byte) ([]byte, bool) {
		calls++
		return []byte{0, 0, 0, 0}, len(in) == 1 && in[0] == 1
	}}}
	compressed := func(id uint16, n int, data byte) message {
		return messageForTest(mtCompressedCertificate, joined(u16(id), []byte{byte(n >> 16), byte(n >> 8), byte(n)}, prefixed24([]byte{data}))...)
	}
	expectAlert(t, h.processCertificate(messageForTest(mtCompressedCertificate, 1, 2, 3)), SSL_AD_DECODE_ERROR)
	check := func(msg message, alert byte, reason Reason, detail string) {
		t.Helper()
		err := h.processCertificate(msg)
		expectAlert(t, err, alert)
		if !errors.Is(err, reason) || !strings.Contains(err.Error(), detail) {
			t.Fatalf("compression error %v, want %v with %q", err, reason, detail)
		}
	}
	check(compressed(2, MaxCertList+1, 1), SSL_AD_ILLEGAL_PARAMETER, SSL_R_UNCOMPRESSED_CERT_TOO_LARGE, fmt.Sprintf("requested=%d", MaxCertList+1))
	check(compressed(99, 4, 1), SSL_AD_ILLEGAL_PARAMETER, SSL_R_UNKNOWN_CERT_COMPRESSION_ALG, "alg=99")
	if calls != 0 {
		t.Fatal("tried to decompress malformed or oversized certificate")
	}
	check(compressed(2, MaxCertList, 1), SSL_AD_DECODE_ERROR, SSL_R_CERT_DECOMPRESSION_FAILED, fmt.Sprintf("alg=2 got=4 expected=%d", MaxCertList))
	check(compressed(2, 4, 2), SSL_AD_DECODE_ERROR, SSL_R_CERT_DECOMPRESSION_FAILED, "alg=2")
	expectAlert(t, h.processCertificate(compressed(2, 4, 1)), SSL_AD_CERTIFICATE_REQUIRED)
	if calls != 3 {
		t.Fatalf("decompress called %d times", calls)
	}
}

func TestVerifyPeerAndReverify(t *testing.T) {
	h := extHandshake(TLS13)
	expectAlert(t, h.verifyPeerCert(), SSL_AD_CERTIFICATE_UNKNOWN)
	h.newSession.certs = [][]byte{{42}}
	expectAlert(t, h.verifyPeerCert(), SSL_AD_CERTIFICATE_UNKNOWN)
	h.newSession.ocspResponse, h.newSession.signedCertTimestampList = []byte{11}, []byte{12}
	h.ssl.ctx.Now = func() time.Time {
		t.Fatal("certificate verification must not sample the TLS session clock")
		return time.Time{}
	}
	rejected := errors.New("certificate expired")
	calls := 0
	h.config.CustomVerifyCallback = func(ctx context.Context, conn *Conn, _ *byte) error {
		chain, ocsp, sct := conn.Get0PeerCertificates(), conn.Get0OCSPResponse(), conn.Get0SignedCertTimestampList()
		calls++
		if ctx != h.ctx || len(chain) != 1 || chain[0][0] != 42 || ocsp[0] != 11 || sct[0] != 12 {
			t.Fatal("wrong verification inputs")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return rejected
	}
	for _, err := range []error{h.verifyPeerCert(), h.reverifyPeerCert(true)} {
		expectAlert(t, err, SSL_AD_CERTIFICATE_UNKNOWN)
		if !errors.Is(err, rejected) || !errors.Is(err, SSL_R_CERTIFICATE_VERIFY_FAILED) {
			t.Fatal("lost certificate error")
		}
	}
	if err := h.reverifyPeerCert(false); !errors.Is(err, rejected) || !errors.Is(err, SSL_R_CERTIFICATE_VERIFY_FAILED) {
		t.Fatalf("should not send early alert: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h.ctx = ctx
	if err := h.reverifyPeerCert(false); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if calls != 4 {
		t.Fatalf("verified %d times", calls)
	}
}

func TestExtensionResponseForMissingEMS(t *testing.T) {
	h := extHandshake(TLS12)
	h.ssl.establishedSession = &Session{extendedMasterSecret: true}
	expectAlert(t, h.parseServerHelloExtensions(cbsForTest(nil)), SSL_AD_ILLEGAL_PARAMETER)
	h = extHandshake(TLS12)
	h.ssl.establishedSession = &Session{}
	expectAlert(t, h.parseServerHelloExtensions(cbsForTest(extForTest(extExtendedMasterSecret))), SSL_AD_ILLEGAL_PARAMETER)
}

func TestApplicationProtocolRegistrations(t *testing.T) {
	for _, invalid := range [][]byte{nil, {0}, {2, 'h'}, {2, 'h', '2', 0}, {255, 1}} {
		if isValidALPNList(invalid) {
			t.Fatalf("invalid ALPN accepted %x", invalid)
		}
	}
	config := &Config{UseNewALPSCodepoint: true}
	protos := []byte("\x02h2\x08http/1.1")
	if config.SetALPNProtos(protos) != nil || config.SetALPNProtos([]byte{1}) != SSL_R_INVALID_ALPN_PROTOCOL_LIST {
		t.Fatal("ALPN registration result")
	}
	protos[0] = 0
	settings := []byte{42}
	config.AddApplicationSettings("other", nil)
	config.AddApplicationSettings("h2", settings)
	config.AddApplicationSettings("h2", nil)
	settings[0] = 0
	c := testClientConnection(&testOptions{Config: *config}, nil, nil)
	if first, ok := c.hs.getLocalApplicationSettings("h2"); !ok || !bytes.Equal(first, []byte{42}) {
		t.Fatal("expected the first matching settings to be copied")
	}

	h := c.hs
	h.maxVersion = TLS13
	var out bs.CBB
	if !out.Init(32) || !h.extALPNAddClientHello(&out, &out, clientHelloUnencrypted) ||
		!h.extALPSAddClientHello(&out, &out, clientHelloUnencrypted) || !h.extALPSAddClientHelloOld(&out, &out, clientHelloUnencrypted) {
		t.Fatal("cannot serialize application protocols")
	}
	want := joined(extForTest(extALPN, prefixed16([]byte("\x02h2\x08http/1.1"))),
		extForTest(extALPS, prefixed16([]byte("\x05other\x02h2\x02h2"))))
	if !bytes.Equal(out.Data(), want) {
		t.Fatalf("ALPN and ALPS registrations not independent: %x", out.Data())
	}
	if h.isALPNProtocolAllowed([]byte("other")) || !h.isALPNProtocolAllowed([]byte("http/1.1")) {
		t.Fatal("ALPN allowlist")
	}
}

func TestTranscriptRetryAndPSK(t *testing.T) {
	var tr transcript
	tr.init()
	if tr.digest() != nil || tr.initHash(&Cipher{}) {
		t.Fatal("uninitialized handshake digest")
	}
	first := handshakeMessage(mtClientHello, bytes.Repeat([]byte{1}, 249))
	session := testPSK()
	hash256 := sha256.Sum256(first)
	if !tr.update(first) || !tr.initHash(session.cipher) || !bytes.Equal(tr.getHash(), hash256[:]) {
		t.Fatal("ClientHello digest for early data")
	}

	// A new suite may select a different hash before the buffer is freed.
	hash384 := sha512.Sum384(first)
	if !tr.initHash(GetCipherByValue(0x1302)) || tr.digestLen() != len(hash384) || !bytes.Equal(tr.getHash(), hash384[:]) {
		t.Fatal("did not rehash ClientHello with SHA-384")
	}
	var ctx digest.Context
	var out [digest.MaxMDSize]byte
	if !tr.copyToHashContext(&ctx, digest.SHA256()) || !ctx.FinalEx(out[:], nil) ||
		!bytes.Equal(out[:len(hash256)], hash256[:]) || !bytes.Equal(tr.getHash(), hash384[:]) {
		t.Fatal("PSK with a different hash changed the rolling digest")
	}

	if !tr.initHash(GetCipherByValue(0x1303)) || !tr.updateForHelloRetryRequest() {
		t.Fatal("HelloRetryRequest")
	}
	synthetic := handshakeMessage(mtMessageHash, hash256[:])
	retry := handshakeMessage(mtServerHello, []byte{2})
	expected := sha256.Sum256(joined(synthetic, retry))
	if !tr.update(retry) || !bytes.Equal(tr.buffer, joined(synthetic, retry)) || !bytes.Equal(tr.getHash(), expected[:]) {
		t.Fatal("wrong message_hash transcript")
	}
	tr.freeBuffer()
	if tr.copyToHashContext(&ctx, digest.SHA384()) {
		t.Fatal("recomputed SHA-384 without a buffer")
	}
	second := bytes.Repeat([]byte{3}, 287)
	if binder, err := tr.pskBinder(session, second, 35); err != nil || len(binder) != len(hash256) ||
		!bytes.Equal(tr.getHash(), expected[:]) {
		t.Fatal("computing the binder mutated the transcript")
	}
	hello := handshakeMessage(mtClientHello, second)
	expected = sha256.Sum256(joined(synthetic, retry, hello))
	if !tr.update(hello) || !bytes.Equal(tr.getHash(), expected[:]) || tr.buffer != nil {
		t.Fatal("rolling digest after the second ClientHello")
	}
	tr.init()
	if tr.buffer == nil || len(tr.buffer) != 0 || tr.digest() != nil {
		t.Fatal("Init retained transcript state")
	}
}

func TestMultiplePSKBinders(t *testing.T) {
	h := testClientConnection(earlyConfig(), nil, nil).hs
	h.maxVersion = TLS13
	first, second := testPSK(), testPSK()
	second.cipher = GetCipherByValue(0x1302)
	second.ticket = []byte{5, 6, 7}
	second.secret = bytes.Repeat([]byte{1}, 48)
	h.preSharedKeys = []*Session{first, second}
	var out, exts bs.CBB
	if !out.Init(32) || !out.AddU16(TLS12) || !out.AddU16LengthPrefixed(&exts) {
		t.Fatal("encoding extensions")
	}
	if err := h.addPreSharedKey(&out, &exts, new(int), clientHelloUnencrypted); err != nil {
		t.Fatal(err)
	}
	body := cbsForTest(out.Data())
	var ext, psk, identities, binders bs.CBS
	var typ uint16
	if !body.Skip(2) || !body.GetU16LengthPrefixed(&ext) || body.Len() != 0 ||
		!ext.GetU16(&typ) || typ != extPreSharedKey || !ext.GetU16LengthPrefixed(&psk) || ext.Len() != 0 ||
		!psk.GetU16LengthPrefixed(&identities) || !psk.GetU16LengthPrefixed(&binders) || psk.Len() != 0 {
		t.Fatal("invalid PSK encoding")
	}
	n := binders.Len() + 2
	for i, session := range h.preSharedKeys {
		var ticket, binder bs.CBS
		var age uint32
		if !identities.GetU16LengthPrefixed(&ticket) || !ticket.MemEqual(session.ticket) ||
			!identities.GetU32(&age) || age != 100123 ||
			!binders.GetU8LengthPrefixed(&binder) || binder.Len() != digest.Size(session.digest()) {
			t.Fatalf("PSK %d: malformed ticket or binder", i)
		}
		want, err := h.transcript.pskBinder(session, out.Data(), n)
		if err != nil || !binder.MemEqual(want) {
			t.Fatalf("PSK %d: invalid binder", i)
		}
		identity := cbsForTest(u16(uint16(i)))
		got, err := h.parseServerPreSharedKey(new(byte), &identity)
		if identity.Len() != 0 {
			t.Fatalf("PSK %d: identity was not consumed", i)
		}
		if err != nil || got != session {
			t.Fatalf("PSK %d: bad identity selection", i)
		}
	}
	if binders.Len() != 0 || identities.Len() != 0 {
		t.Fatal("extra binder or identity")
	}
	identity := cbsForTest(u16(2))
	_, err := h.parseServerPreSharedKey(new(byte), &identity)
	expectAlert(t, err, SSL_AD_UNKNOWN_PSK_IDENTITY)
	identity = cbsForTest([]byte{1})
	_, err = h.parseServerPreSharedKey(new(byte), &identity)
	expectAlert(t, err, SSL_AD_DECODE_ERROR)
}

func TestCertificateRequestRetainsAuthorities(t *testing.T) {
	types := []byte{1, 64}
	sigAlgs := prefixed16(u16(SignECDSAP256SHA256), u16(SignRSAPSSRSAESHA256))
	authorities := prefixed16(prefixed16([]byte{1, 2, 3}), prefixed16([]byte{0x30, 0}))
	for _, version := range []uint16{TLS12, TLS13} {
		h := extHandshake(version)
		var wait hsWait
		var err error
		var request []byte
		if version == TLS12 {
			request = handshakeMessage(mtCertificateRequest, []byte{byte(len(types))}, types, sigAlgs, authorities)
			h.ssl.hsBuf = request
			wait, err = h.doReadCertificateRequest()
		} else {
			request = handshakeMessage(mtCertificateRequest, []byte{0}, prefixed16(
				extForTest(extSignatureAlgorithms, sigAlgs),
				extForTest(extCertificateAuthorities, authorities)))
			h.ssl.hsBuf = request
			wait, err = h.doReadCertificateRequestTLS13()
		}
		if wait != hsOK || err != nil {
			t.Fatalf("TLS %x: wait %v, %v", version, wait, err)
		}
		for i := range request {
			request[i] = 0
		}
		if !h.certRequest || len(h.caNames) != 2 || !bytes.Equal(h.caNames[0], []byte{1, 2, 3}) ||
			!bytes.Equal(h.caNames[1], []byte{0x30, 0}) || len(h.peerSigAlgs) != 2 ||
			h.peerSigAlgs[1] != SignRSAPSSRSAESHA256 {
			t.Fatalf("TLS %x: certificate request not retained", version)
		}
		if version == TLS12 && !bytes.Equal(h.certificateTypes, types) {
			t.Fatalf("incorrect certificate types %x", h.certificateTypes)
		}
	}
	h := extHandshake(TLS13)
	h.ssl.hsBuf = handshakeMessage(mtCertificateRequest, []byte{0}, prefixed16(
		extForTest(extSignatureAlgorithms, sigAlgs),
		extForTest(extCertificateAuthorities, prefixed16())))
	_, err := h.doReadCertificateRequestTLS13()
	expectAlert(t, err, SSL_AD_DECODE_ERROR)
}

func TestServerPaddingExtension(t *testing.T) {
	ext := extensions[extensionFind(extServerPadding)]
	h := extHandshake(TLS13)
	var out bs.CBB
	if !out.Init(0) || !ext.addClientHello(h, &out, &out, clientHelloUnencrypted) || out.Len() != 0 {
		t.Fatal("default client requested server padding")
	}
	expectAlert(t, h.parseServerHelloExtensions(cbsForTest(extForTest(extServerPadding))), SSL_AD_UNSUPPORTED_EXTENSION)
	for _, size := range []uint16{0, 1, 16384, 65535} {
		h = extHandshake(TLS13)
		h.config.SetServerPaddingRequest(size)
		if !out.Init(0) || !ext.addClientHello(h, &out, &out, clientHelloUnencrypted) || !bytes.Equal(out.Data(), extForTest(extServerPadding, u16(size))) {
			t.Fatalf("request for %d bytes: %x", size, out.Data())
		}
		h.extensionsSent |= 1 << extensionFind(extServerPadding)
		if err := h.parseServerHelloExtensions(cbsForTest(nil)); err != nil || h.ssl.ServerSentRequestedPadding() {
			t.Fatalf("absent response: %v", err)
		}
		if size == 65535 {
			// A response this large cannot fit in the extensions vector.
			continue
		}
		bad := extForTest(extServerPadding, make([]byte, int(size)+1))
		expectAlert(t, h.parseServerHelloExtensions(cbsForTest(bad)), SSL_AD_DECODE_ERROR)
		if h.ssl.ServerSentRequestedPadding() {
			t.Fatal("accepted a length mismatch")
		}
		// The receiver checks only the size of the contents.
		good := extForTest(extServerPadding, bytes.Repeat([]byte{1}, int(size)))
		if err := h.parseServerHelloExtensions(cbsForTest(good)); err != nil || !h.ssl.ServerSentRequestedPadding() {
			t.Fatalf("response for %d bytes: %v", size, err)
		}
		h.ssl.hs = nil
		if !h.ssl.ServerSentRequestedPadding() {
			t.Fatal("lost the padding result after the handshake")
		}
	}
	h = extHandshake(TLS12)
	h.config.SetServerPaddingRequest(0)
	h.extensionsSent |= 1 << extensionFind(extServerPadding)
	expectAlert(t, h.parseServerHelloExtensions(cbsForTest(extForTest(extServerPadding))), SSL_AD_UNSUPPORTED_EXTENSION)
}

func TestPaddingExtensionBounds(t *testing.T) {
	for _, size := range []int{0, 1, 65535, 65536} {
		var out bs.CBB
		if !out.Init(0) {
			t.Fatal("CBB init")
		}
		if ok := addPaddingExtension(&out, extPadding, size); ok != (size <= 65535) {
			t.Fatalf("padding size %d: %v", size, ok)
		}
		if size <= 65535 && !bytes.Equal(out.Data(), extForTest(extPadding, make([]byte, size))) {
			t.Fatalf("encoded padding size %d", size)
		}
	}
}

func TestHandshakeParseAlertOutput(t *testing.T) {
	h := extHandshake(TLS13)
	alert := byte(0xff)
	check := func(err error, want byte) {
		t.Helper()
		expectAlert(t, err, want)
		if alert != want {
			t.Fatalf("got alert %d, want %d", alert, want)
		}
		alert = 0xff
	}
	_, err := h.parseServerHelloTLS13(&alert, messageForTest(mtCertificate))
	check(err, SSL_AD_UNEXPECTED_MESSAGE)
	_, err = h.parseServerHelloTLS13(&alert, messageForTest(mtServerHello))
	check(err, SSL_AD_DECODE_ERROR)
	ev := extForTest(extSupportedVersions, u16(TLS13))
	versions := newSSLExtension(extSupportedVersions, true)
	check(parseExtensions(cbsForTest(joined(ev, ev)), &alert, []*sslExtension{&versions}, false), SSL_AD_ILLEGAL_PARAMETER)
	check(parseExtensions(cbsForTest(ev), &alert, nil, false), SSL_AD_UNSUPPORTED_EXTENSION)
	if err := parseExtensions(cbsForTest(ev), &alert, []*sslExtension{&versions}, false); err != nil ||
		alert != 0xff || !versions.present || !versions.data.MemEqual(u16(TLS13)) {
		t.Fatalf("supported_versions: alert %d, %v", alert, err)
	}
	_, err = parseFlagsExtensionRequest(cbsForTest([]byte{2, 1, 0}), &alert)
	check(err, SSL_AD_ILLEGAL_PARAMETER)
	ca := cbsForTest([]byte{0, 1, 0})
	_, err = parseCAList(&alert, &ca)
	check(err, SSL_AD_DECODE_ERROR)
	empty := cbsForTest(nil)
	check(h.parseCertChain(&alert, &empty), SSL_AD_DECODE_ERROR)
	check(h.checkPeerSigAlg(&alert, 0xff01), SSL_AD_ILLEGAL_PARAMETER)
	identity := cbsForTest(u16(1))
	_, err = h.parseServerPreSharedKey(&alert, &identity)
	check(err, SSL_AD_UNKNOWN_PSK_IDENTITY)
	if identity.Len() != 0 {
		t.Fatal("the PSK parser did not consume the selected identity")
	}
}

func TestServerKeyShareOutputs(t *testing.T) {
	for _, id := range []uint16{GroupP256, GroupP384, GroupP521, GroupX25519} {
		h := extHandshake(TLS13)
		client := createKeyShare(id)
		h.keyShares = []keyShare{client}
		var pub, ciphertext bs.CBB
		if !pub.Init(160) || !ciphertext.Init(160) {
			t.Fatal("CBB initialization failed")
		}
		if err := client.generate(&pub); err != nil {
			t.Fatal(err)
		}
		alert := byte(0xff)
		server := createKeyShare(id).(ecdheKeyShare)
		want, err := server.encap(&ciphertext, &alert, pub.Data())
		if err != nil || alert != SSL_AD_INTERNAL_ERROR {
			t.Fatalf("group %d encap: alert %d, %v", id, alert, err)
		}
		// Encap and Decap initialize the failure code even on success.
		alert = 0xff
		contents := cbsForTest(joined(u16(id), prefixed16(ciphertext.Data())))
		got, err := h.parseServerKeyShare(&alert, &contents)
		if err != nil || !bytes.Equal(got, want) || alert != SSL_AD_INTERNAL_ERROR ||
			contents.Len() != 0 || h.newSession.groupID != id || len(h.keyShares) != 0 {
			t.Fatalf("group %d decap: alert %d, %v", id, alert, err)
		}
	}
}

func TestServerHelloExtensionAlertOutput(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		quic bool
		want byte
	}{
		{"ok", alpnForTest("h2"), false, 0},
		{"default", extForTest(extServerName, []byte{1}), false, SSL_AD_DECODE_ERROR},
		{"unknown", extForTest(0x7a7a), false, SSL_AD_UNSUPPORTED_EXTENSION},
		{"unadvertised", alpnForTest("h3"), false, SSL_AD_ILLEGAL_PARAMETER},
		{"missing-alpn", nil, true, SSL_AD_NO_APPLICATION_PROTOCOL},
		{"missing-params", alpnForTest("h2"), true, SSL_AD_MISSING_EXTENSION},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := extHandshake(TLS13)
			if tc.quic {
				h.ssl.quicMethod = &quicTestCallbacks{}
			}
			alert := byte(0xff)
			err := h.scanServerHelloExtensions(cbsForTest(tc.data), &alert)
			if tc.want == 0 {
				if err != nil || alert != 0xff {
					t.Fatalf("successful scan changed the output: %d, %v", alert, err)
				}
				return
			}
			expectAlert(t, err, tc.want)
			if alert != tc.want {
				t.Fatalf("got alert %d, want %d", alert, tc.want)
			}
		})
	}
}

func TestServerHelloExtensionDiagnostics(t *testing.T) {
	h := extHandshake(TLS13)
	err := h.parseServerHelloExtensions(cbsForTest(extForTest(extServerName, []byte{1})))
	expectAlert(t, err, SSL_AD_DECODE_ERROR)
	if !strings.Contains(err.Error(), "error parsing extension 0") {
		t.Fatal(err)
	}
	h.ssl.quicMethod = &quicTestCallbacks{}
	err = h.parseServerHelloExtensions(cbsForTest(nil))
	expectAlert(t, err, SSL_AD_NO_APPLICATION_PROTOCOL)
	if !strings.Contains(err.Error(), "missing extension 16") {
		t.Fatal(err)
	}
	err = h.parseServerHelloExtensions(cbsForTest(alpnForTest("h2")))
	expectAlert(t, err, SSL_AD_MISSING_EXTENSION)
	if !strings.Contains(err.Error(), "missing extension 57") {
		t.Fatal(err)
	}
}

func TestQUICTransportParameterCodepoint(t *testing.T) {
	for _, typ := range []uint16{extQUICTransportParameters, extQUICTransportParametersLegacy} {
		q := newTestQUICClient(earlyConfig(), []byte{1}, new(quicTestCallbacks))
		q.SetQUICUseLegacyCodepoint(typ == extQUICTransportParametersLegacy)
		if err := q.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		for _, id := range []uint16{extQUICTransportParameters, extQUICTransportParametersLegacy} {
			if sent := q.hs.extensionsSent&(1<<extensionFind(id)) != 0; sent != (id == typ) {
				t.Errorf("codepoint %x: extension %x sent=%v", typ, id, sent)
			}
		}
		q.Abort()
	}
}

func TestQUICTransportParameterLifetime(t *testing.T) {
	input := []byte{1, 2, 3}
	ctx, err := NewContext(false)
	if err != nil {
		t.Fatal(err)
	}
	callbacks := &quicTestCallbacks{}
	ctx.SetQUICMethod(callbacks)
	q, config, err := NewSSL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	q.SetShedHandshakeConfig(true)
	if q.quicMethod != callbacks || q.config != config || q.ctx != ctx || config == &ctx.Config {
		t.Fatal("QUIC callbacks and options must belong to this SSL connection")
	}
	if !config.SetQUICTransportParams(input) || (*Config)(nil).SetQUICTransportParams(input) {
		t.Fatal("unexpected transport parameter setter result")
	}
	peer := cbsForTest(input)
	if err := q.hs.extQUICTransportParamsParseServerHello(new(byte), &peer); err != nil {
		t.Fatal(err)
	}
	input[0] = 9
	q.maybeShedHandshakeConfig()
	if !bytes.Equal(q.config.quicTransportParams, []byte{1, 2, 3}) {
		t.Fatal("ClientHello transport parameters not retained for retry")
	}
	q.hs = nil
	q.maybeShedHandshakeConfig()
	if q.config != nil || !bytes.Equal(q.PeerTransportParameters(), []byte{1, 2, 3}) {
		t.Fatal("only the peer transport parameters should survive the handshake")
	}
}

func TestApplicationSettingsPresence(t *testing.T) {
	for _, tc := range []struct {
		alps     []byte
		present  bool
		settings []byte
	}{
		{nil, false, nil},
		{extForTest(extALPS), true, []byte{}},
		{extForTest(extALPS, []byte{1}), true, []byte{1}},
	} {
		h := extHandshake(TLS13)
		h.ssl.hsBuf = handshakeMessage(mtEncryptedExtensions, prefixed16(alpnForTest("h2"), tc.alps))
		if wait, err := h.doReadEncryptedExtensions(); wait != hsOK || err != nil {
			t.Fatal(wait, err)
		}
		settings := h.ssl.PeerApplicationSettings()
		if h.ssl.HasApplicationSettings() != tc.present || !bytes.Equal(settings, tc.settings) {
			t.Fatalf("ALPS %x: present=%v settings=%x", tc.alps, h.ssl.HasApplicationSettings(), settings)
		}
		if len(settings) > 0 {
			settings[0]++
			if !bytes.Equal(h.ssl.PeerApplicationSettings(), tc.settings) {
				t.Fatal("application settings exposed a mutable buffer")
			}
		}
	}
}
