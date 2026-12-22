package ssl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func testServerHello(random, sid []byte, cipher uint16, exts ...[]byte) []byte {
	return handshakeMessage(mtServerHello, u16(TLS12), random, append([]byte{byte(len(sid))}, sid...), u16(cipher), []byte{0}, prefixed16(exts...))
}
func handshakeRecord(messages ...[]byte) []byte {
	return joined([]byte{recordHandshake, 3, 3}, prefixed16(messages...))
}

type parseVector struct {
	op   byte
	data []byte
}
type parseTransport struct {
	net.Conn
	data *bytes.Reader
}

func (p parseTransport) Read(b []byte) (int, error) { return p.data.Read(b) }

func parseResult(t *testing.T, v parseVector) byte {
	alert, _ := parseResultWithError(t, v)
	return alert
}

func parseResultWithError(t *testing.T, v parseVector) (byte, error) {
	t.Helper()
	cfg := &testOptions{Config: *extHandshake(TLS13).config, LegacyServerConnect: true}
	cfg.Groups = []uint16{GroupX25519, GroupP256, GroupP384}
	cfg.KeyShares = []uint16{GroupX25519}
	cfg.CertCompression = []CertCompression{{ID: 2, Decompress: func(int, []byte) ([]byte, bool) { return nil, false }}}
	cfg.ServerName = "proxy.example"
	if v.op == 'Q' {
		if cfg.SetALPNProtos([]byte("\x02h3")) != nil {
			t.Fatal("failed to configure HTTP/3")
		}
		cfg.alpsConfigs = nil
		if !cfg.AddApplicationSettings("h3", nil) {
			t.Fatal("failed to configure HTTP/3 application settings")
		}
		rec := new(quicTestCallbacks)
		q := newTestQUICClient(cfg, []byte{1}, rec)
		defer q.Abort()
		if err := q.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		q.version = TLS13
		h := q.hs
		h.getNewSession()
		h.newCipher = GetCipherByValue(0x1301)
		h.newSession.cipher = h.newCipher
		err := h.parseServerHelloExtensions(cbsForTest(v.data))
		if err == nil && len(rec.alerts) == 0 {
			return 0, nil
		}
		if err == nil || len(rec.alerts) != 1 {
			t.Fatalf("QUIC input %.30x, alerts %x: %v", v.data, rec.alerts, err)
		}
		return rec.alerts[0], err
	}
	var out bytes.Buffer
	bio := parseTransport{Conn: &boundedBIO{out: &out, credit: 65536}, data: bytes.NewReader(v.data)}
	c := testClientConnection(cfg, bio, nil)
	h := c.hs
	h.ctx = context.Background()
	if _, err := h.doStartConnect(); err != nil {
		t.Fatal(err)
	}
	c.pendingFlight = nil
	var err error
	if v.op == 'H' {
		h.sessionID = bytes.Repeat([]byte{0xa5}, 32)
		err = c.doHandshake()
	} else {
		c.version = TLS13
		h.newCipher = GetCipherByValue(0x1301)
		if v.op == 'e' || v.op == 'r' {
			c.version = TLS12
			h.newCipher = GetCipherByValue(0xc02b)
		}
		h.getNewSession()
		switch v.op {
		case 'E', 'e':
			err = h.parseServerHelloExtensions(cbsForTest(v.data))
		case 'C':
			err = h.processCertificate(messageForTest(mtCertificate, v.data...))
		case 'Z':
			err = h.processCertificate(messageForTest(mtCompressedCertificate, v.data...))
		case 'r', 'R':
			h.transcript.initHash(h.newCipher)
			if !c.appendHandshakeData(v.data) {
				t.Fatal("could not buffer CertificateRequest")
			}
			h.state = stateReadCertificateRequest
			if v.op == 'R' {
				h.state, h.tls13State = stateTLS13, state13ReadCertificateRequest
			}
			wait, result := h.clientHandshake()
			if wait != hsError && wait != hsReadMessage {
				t.Fatalf("unexpected CertificateRequest state %v", wait)
			}
			err = result
		case 'N':
			c.establishedSession = h.newSession
			c.establishedSession.cipher = GetCipherByValue(0x1301)
			c.establishedSession.secret = make([]byte, 32)
			_, err = c.createSessionWithTicket(cbsForTest(v.data))
		default:
			t.Fatalf("unknown operation %q", v.op)
		}
	}

	// Capture what reached the BIO, as in the reference message callback.
	// A rejected HelloRetryRequest may have queued a ChangeCipherSpec.
	for wire := out.Bytes(); len(wire) > 0; {
		if len(wire) < recordHeaderLength {
			t.Fatal("truncated outgoing header")
		}
		n := recordHeaderLength + int(binary.BigEndian.Uint16(wire[3:]))
		if n > len(wire) {
			t.Fatal("truncated outgoing record")
		}
		if wire[0] == recordAlert {
			if n != recordHeaderLength+2 || n != len(wire) || wire[recordHeaderLength] != alertFatal || err == nil {
				t.Fatalf("input %.30x, invalid fatal alert %.30x: %v", v.data, wire, err)
			}
			return wire[recordHeaderLength+1], err
		}
		wire = wire[n:]
	}
	if err == nil || v.op == 'H' && err == io.ErrUnexpectedEOF {
		return 0, nil
	}
	return 255, err
}

func referenceVectors(t *testing.T) []parseVector {
	var vectors []parseVector
	add := func(op byte, body []byte) { vectors = append(vectors, parseVector{op, body}) }
	mutate := func(op byte, body []byte) {
		add(op, body)
		for i, b := range body {
			if op != 'H' && i < 16 {
				add(op, body[:i])
			}
			for _, delta := range []byte{1, 0x80} {
				next := bytes.Clone(body)
				next[i] = b ^ delta
				add(op, next)
			}
		}
	}
	alpn := alpnForTest("h2")
	alps := extForTest(extALPS, []byte{1, 2})
	ocsp := extForTest(extStatusRequest, []byte{1}, prefixed24([]byte{1, 2}))
	sct := extForTest(extSCT, prefixed16(prefixed16([]byte{1})))
	ta := extForTest(extTrustAnchors, prefixed16([]byte{1, 2}))
	var extensionTypes []uint16
	for _, extension := range extensions {
		extensionTypes = append(extensionTypes, extension.value)
	}
	extensionTypes = append(extensionTypes, 0x3a3a, extPreSharedKey)
	for _, op := range []byte{'E', 'e'} {
		for _, typ := range extensionTypes {
			add(op, extForTest(typ))
			add(op, extForTest(typ, []byte{0}))
			add(op, joined(extForTest(typ), extForTest(typ)))
		}
		for _, body := range [][]byte{
			alpn, alpnForTest("h3"), joined(alpn, alps), joined(alpnForTest("http/1.1"), alps),
			joined(extForTest(extExtendedMasterSecret), extForTest(extSessionTicket), extForTest(extRenegotiate, []byte{0}), sct),
			ta, ocsp, extForTest(extECPointFormats, []byte{1, 0}),
			extForTest(extECH, prefixed16(extForTest(33))),
		} {
			mutate(op, body)
		}
	}
	cert := testCertificate(t)
	entry := func(exts ...[]byte) []byte { return joined(prefixed24(cert), prefixed16(exts...)) }
	chain := func(entries ...[]byte) []byte { return joined([]byte{0}, prefixed24(entries...)) }
	mutate('C', chain(entry(ocsp, sct, extForTest(extTrustAnchors))))
	add('C', chain(entry(), entry(extForTest(extTrustAnchors))))
	add('C', chain(entry(ta)))
	add('C', chain(entry(ocsp, ocsp)))
	add('C', chain())
	for _, spki := range [][]byte{ed25519SPKI(32, 0), ed25519SPKI(0, 0), ed25519SPKI(31, 0), ed25519SPKI(33, 0), ed25519SPKI(32, 1), ed25519SPKI(32, 0, 5, 0)} {
		add('C', chain(joined(prefixed24(leafWithSPKI(spki)), prefixed16())))
	}
	mutate('Z', []byte{0, 2, 0, 0, 8, 0, 0, 1, 0})
	add('Z', []byte{0, 2, 1, 144, 1, 0, 0, 1, 0})
	early := extForTest(extEarlyData, []byte{255, 255, 255, 255})
	flags := extForTest(extTLSFlags, []byte{2, 0, 1})
	mutate('N', ticketForTest(7200, []byte{1, 2, 3}, early, flags))
	add('N', ticketForTest(0, []byte{1}, flags, flags))
	add('N', ticketForTest(0, nil))
	sid := bytes.Repeat([]byte{0xa5}, 32)
	random := bytes.Repeat([]byte{3}, 32)
	versions := extForTest(extSupportedVersions, u16(TLS13))
	cookie := extForTest(extCookie, prefixed16([]byte{1, 2, 3}))
	share := extForTest(extKeyShare, u16(GroupP256))
	hrr := func(exts ...[]byte) []byte {
		return testServerHello(helloRetryRequest[:], sid, 0x1301, versions, joined(exts...))
	}
	for _, body := range [][]byte{
		hrr(), hrr(share), hrr(cookie), hrr(cookie, share), hrr(share, share),
		hrr(extForTest(extKeyShare, u16(GroupX25519))), hrr(extForTest(extKeyShare, u16(0x9999))),
		hrr(extForTest(extCookie)), hrr(extForTest(extCookie, u16(0))),
		hrr(extForTest(extECH, make([]byte, 7)), cookie), hrr(extForTest(extECH, make([]byte, 8)), cookie),
		joined(hrr(cookie), []byte{0}), joined(hrr(share), hrr(share)),
		testServerHello(random, nil, 0xc02b, alpn), testServerHello(random, sid, 0xc02b),
		testServerHello(random, sid, 0x1301, versions), testServerHello(random, sid, 0x1301, versions, share),
		testServerHello(random, sid, 0x1301, versions, extForTest(extKeyShare, u16(GroupX25519), prefixed16(make([]byte, 32)))),
		testServerHello(random, sid, 0x1301, versions, extForTest(extPreSharedKey, u16(0))),
		testServerHello(random, nil, 0xffff), testServerHello(random, nil, 0xc023),
	} {
		add('H', handshakeRecord(body))
	}
	for _, sentinel := range []string{"DOWNGRD\x00", "DOWNGRD\x01", "\xed\xbf\xb4\xa8\xc2\x47\x10\xff"} {
		add('H', handshakeRecord(testServerHello(joined(random[:24], []byte(sentinel)), nil, 0xc02b)))
	}
	mutate('H', handshakeRecord(hrr(cookie, share)))
	mutate('H', handshakeRecord(testServerHello(random, nil, 0xc02b, alpn)))
	return vectors
}

func appendSSLReasons(out []byte, err error) []byte {
	switch e := err.(type) {
	case Reason:
		out = binary.BigEndian.AppendUint16(out, uint16(e))
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			out = appendSSLReasons(out, child)
		}
	case interface{ Unwrap() error }:
		out = appendSSLReasons(out, e.Unwrap())
	}
	return out
}

// TestParserReference compares wire alerts and the ordered SSL error queue.
// A zero alert means success or more input, 255 indicates a local failure
// without a wire alert. Each queue contains 16-bit reason codes ending in 0.
func TestParserReference(t *testing.T) {
	compareParserReference(t, referenceVectors(t),
		"6ac1ba0e86c8738886d651ce59b862de4878456a0921224cdf5fcc2389c3b20e",
		"10742039b2f4f28446433b92119feefbb1585fd3c9f7719f1687a5c800fb834d")
}

// Exercise the QUIC transport parameter and ALPN callbacks in both their
// present and their missing forms. The TLS alert alone does not capture
// whether the callback or the extension scanner queued the SSL reason.
func TestQUICExtensionDiagnosticsReference(t *testing.T) {
	var cases []parseVector
	add := func(body []byte) { cases = append(cases, parseVector{'Q', body}) }
	alpn := alpnForTest("h3")
	alps := extForTest(extALPS, []byte{1, 2})
	tp := extForTest(extQUICTransportParameters, []byte{1, 2, 3})
	legacy := extForTest(extQUICTransportParametersLegacy, []byte{1})
	for _, body := range [][]byte{
		nil, alpn, tp, joined(alpn, legacy), joined(alpn, legacy, tp),
		joined(alpn, extForTest(extQUICTransportParameters)), joined(alpn, alps),
		joined(alpnForTest("h2"), tp), joined(alpnForTest(""), tp),
		joined(tp, tp, alpn), joined(alpn, tp, alpn), joined(tp, alps),
	} {
		add(body)
	}
	for _, body := range [][]byte{joined(alpn, tp), joined(tp, alpn), joined(alps, alpn, tp)} {
		add(body)
		for i := range body {
			add(body[:i])
			for _, delta := range []byte{1, 0x80} {
				next := bytes.Clone(body)
				next[i] ^= delta
				add(next)
			}
		}
	}
	compareParserReference(t, cases,
		"2a696a8b7227e345ebb2e01b35bb61bca3a18317cd33133d87deb12c3d1e3691",
		"8142f1b09f5aabdf8a50ab38cf1d850bbdadd4b36b1ad60406dc4574ddf89157")
}

func TestTLSRecordParserReference(t *testing.T) {
	var cases []parseVector
	add := func(record []byte) { cases = append(cases, parseVector{'H', record}) }
	for n := 0; n < 256; n++ {
		add([]byte{recordAlert, 3, 3, 0, 2, alertFatal, byte(n)})
	}
	for _, level := range []byte{0, alertWarning, alertFatal, 3} {
		for _, code := range []byte{SSL_AD_CLOSE_NOTIFY, SSL_AD_DECODE_ERROR, SSL_AD_USER_CANCELLED, SSL_AD_HANDSHAKE_FAILURE} {
			for length := 0; length <= 3; length++ {
				add([]byte{recordAlert, 3, 3, 0, byte(length), level, code, 0}[:5+length])
			}
		}
	}
	for _, typ := range []byte{recordHandshake, recordChangeCipherSpec, recordApplicationData, recordAlert, 0xff} {
		for _, payload := range [][]byte{nil, {0}, {1}, {1, 1}, {mtServerHello, 0, 0, 0}} {
			add(joined([]byte{typ, 3, 3}, prefixed16(payload)))
		}
		add([]byte{typ, 2, 0, 0, 0})
		add([]byte{typ, 3, 3, 0xff, 0xff})
	}
	add(bytes.Repeat([]byte{recordAlert, 3, 3, 0, 2, alertWarning, SSL_AD_USER_CANCELLED}, 6))
	add(bytes.Repeat([]byte{recordHandshake, 3, 3, 0, 0}, 33))
	add([]byte{recordHandshake, 3, 3, 0, 4, mtServerHello, 0xff, 0xff, 0xff})
	compareParserReference(t, cases,
		"a3465cc7328ebc429af225a33098280d03d1dba81a2dffbf580b8518ede1497c",
		"53a0fa97af29dcaca98c24d0ee0bb5636f5ced568f29785e747a43f95212bace")
}

func compareParserReference(t *testing.T, cases []parseVector, alertDigest, reasonDigest string) {
	t.Helper()
	path := os.Getenv("BORINGSSL_TLS_REFERENCE")
	var input []byte
	for _, v := range cases {
		input = append(input, v.op)
		input = binary.BigEndian.AppendUint32(input, uint32(len(v.data)))
		input = append(input, v.data...)
	}
	var results []byte
	if path != "" {
		cmd := exec.Command(filepath.Join(path, "parse"), "--reasons")
		cmd.Stdin = bytes.NewReader(input)
		cmd.Stderr = os.Stderr
		var err error
		results, err = cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("C digest %x", sha256.Sum256(results))
	}
	var output, alerts []byte
	failed := 0
	counts := map[byte]int{}
	for i, v := range cases {
		alert, err := parseResultWithError(t, v)
		counts[v.op]++
		alerts = append(alerts, alert)
		start := len(output)
		output = append(output, alert)
		output = appendSSLReasons(output, err)
		output = append(output, 0, 0)
		if path != "" {
			n := 1
			for {
				if n+2 > len(results) {
					t.Fatalf("truncated reference result at case %d", i)
				}
				n += 2
				if binary.BigEndian.Uint16(results[n-2:n]) == 0 {
					break
				}
			}
			if !bytes.Equal(output[start:], results[:n]) {
				if failed < 50 {
					t.Errorf("case %d %c: %.30x Go %x BoringSSL %x (%v)", i, v.op, v.data, output[start:], results[:n], err)
				}
				failed++
			}
			results = results[n:]
		}
	}
	if len(results) != 0 {
		t.Fatalf("extra reference bytes: %d", len(results))
	}
	t.Logf("compared %d inputs, %d mismatches", len(cases), failed)
	if digest := fmt.Sprintf("%x", sha256.Sum256(alerts)); digest != alertDigest {
		t.Fatalf("alert digest %s", digest)
	}
	if digest := fmt.Sprintf("%x", sha256.Sum256(output)); digest != reasonDigest {
		t.Fatalf("reason digest %s", digest)
	}
	for _, op := range []byte("eECZNHrR") {
		if counts[op] != 0 {
			t.Logf("%c %d", op, counts[op])
		}
	}
}

func TestServerHelloDowngradeAndRetry(t *testing.T) {
	sid := bytes.Repeat([]byte{0xa5}, 32)
	random := bytes.Repeat([]byte{3}, 32)
	versions := extForTest(extSupportedVersions, u16(TLS13))
	share := extForTest(extKeyShare, u16(GroupP256))
	hrr := func(exts ...[]byte) []byte {
		return testServerHello(helloRetryRequest[:], sid, 0x1301, versions, joined(exts...))
	}
	for i, tc := range []struct {
		msg   []byte
		alert byte
	}{
		{hrr(), SSL_AD_ILLEGAL_PARAMETER},
		{hrr(share), 0},
		{hrr(share, share), SSL_AD_ILLEGAL_PARAMETER},
		{hrr(extForTest(extKeyShare, u16(GroupX25519))), SSL_AD_ILLEGAL_PARAMETER},
		{hrr(extForTest(extKeyShare, u16(0x9999))), SSL_AD_ILLEGAL_PARAMETER},
		{hrr(extForTest(extCookie, u16(0))), SSL_AD_DECODE_ERROR},
		{hrr(extForTest(extECH, make([]byte, 7)), share), SSL_AD_DECODE_ERROR},
		{joined(hrr(share), []byte{0}), SSL_AD_UNEXPECTED_MESSAGE},
		{testServerHello(random, sid, 0xc02b), SSL_AD_ILLEGAL_PARAMETER},
		{testServerHello(random, sid, 0x1301, versions), SSL_AD_MISSING_EXTENSION},
		{testServerHello(random, sid, 0x1301, versions, extForTest(extPreSharedKey, u16(0))), SSL_AD_UNSUPPORTED_EXTENSION},
		{testServerHello(random, nil, 0x1301, versions), SSL_AD_DECODE_ERROR},
		{testServerHello(random, nil, 0xc023), SSL_AD_ILLEGAL_PARAMETER},
		{testServerHello(joined(random[:24], []byte("DOWNGRD\x01")), nil, 0xc02b), SSL_AD_ILLEGAL_PARAMETER},
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			got := parseResult(t, parseVector{'H', handshakeRecord(tc.msg)})
			if got != tc.alert {
				t.Fatalf("got %d, want %d", got, tc.alert)
			}
		})
	}
}

func TestCertificateRequestParserReference(t *testing.T) {
	var cases []parseVector
	add := func(op byte, body []byte) {
		cases = append(cases, parseVector{op, handshakeMessage(mtCertificateRequest, body)})
	}
	mutate := func(op byte, body []byte) {
		add(op, body)
		for i := range body {
			add(op, body[:i])
			next := bytes.Clone(body)
			next[i] ^= 1
			add(op, next)
		}
	}
	sigs := prefixed16(u16(SignECDSAP256SHA256), u16(SignRSAPSSRSAESHA256))
	sigAlgs := extForTest(extSignatureAlgorithms, sigs)
	for _, names := range [][]byte{
		prefixed16(prefixed16([]byte("a")), prefixed16([]byte("bb"))),
		prefixed16(), prefixed16([]byte{0, 3, 1}), {0}, {0, 0, 0},
	} {
		mutate('r', joined([]byte{1, 1}, sigs, names))
		mutate('R', joined([]byte{0}, prefixed16(sigAlgs, extForTest(extCertificateAuthorities, names))))
	}
	for _, exts := range [][]byte{
		nil, sigAlgs, joined(sigAlgs, sigAlgs), joined(sigAlgs, extForTest(0xabab)),
		extForTest(extSignatureAlgorithms, []byte{0, 0}), {0},
	} {
		add('R', joined([]byte{0}, prefixed16(exts)))
	}
	compareParserReference(t, cases,
		"fe3e2967612a73c842f98d449c3cf63ca44e38d8dd133b1716eed5320127a16f",
		"fdc0838474d76eb75862edbbac5139b277c800df901ac7d913fb6898d315de85")
}

// TestCipherQueriesReference covers the complete 16-bit search domain.
// Only the known cipher IDs produce a row, with their KX NID and AEAD bit.
func TestCipherQueriesReference(t *testing.T) {
	var rows bytes.Buffer
	for id := 0; id <= 0xffff; id++ {
		if cipher := GetCipherByValue(uint16(id)); cipher != nil {
			if cipher.ProtocolID() != uint16(id) {
				t.Fatalf("cipher %04x returned %04x", id, cipher.ProtocolID())
			}
			aead := 0
			if cipher.IsAEAD() {
				aead = 1
			}
			fmt.Fprintf(&rows, "%04x %d %d\n", id, cipher.KeyExchangeNID(), aead)
		}
	}
	if path := os.Getenv("BORINGSSL_TLS_REFERENCE"); path != "" {
		ref, err := exec.Command(filepath.Join(path, "parse"), "--cipher-queries").Output()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(rows.Bytes(), ref) {
			t.Fatalf("Go:\n%sBoringSSL:\n%s", rows.Bytes(), ref)
		}
	}
	const digest = "7d1c36faa2093e5f9d4872d321a2efcfd0480ae2e1b105080e4b4886b310e6c2"
	if got := fmt.Sprintf("%x", sha256.Sum256(rows.Bytes())); got != digest {
		t.Fatalf("cipher digest %s\n%s", got, rows.Bytes())
	}
}
