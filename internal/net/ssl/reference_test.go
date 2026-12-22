package ssl

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
)

type serverCertificate struct {
	cert, key string
	roots     []byte
}

func referenceDir(t *testing.T) string {
	t.Helper()
	path := os.Getenv("BORINGSSL_TLS_REFERENCE")
	if path == "" {
		t.Skip("run python -m tools verify to enable the upstream reference")
	}
	return path
}
func generateCertificate(t *testing.T, rsa bool) serverCertificate {
	t.Helper()
	return generateCertificateWithKeyUsage(t, rsa, "digitalSignature,keyEncipherment,keyCertSign")
}

func generateCertificateWithKeyUsage(t *testing.T, rsa bool, usage string) serverCertificate {
	t.Helper()
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	args := []string{"req", "-new", "-x509", "-nodes", "-sha256", "-days", "2", "-subj", "/CN=proxy.example",
		"-addext", "subjectAltName=DNS:proxy.example,IP:127.0.0.1", "-addext", "keyUsage=" + usage,
		"-addext", "extendedKeyUsage=serverAuth", "-keyout", keyPath, "-out", certPath}
	if rsa {
		args = append(args, "-newkey", "rsa:2048")
	} else {
		args = append(args, "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256")
	}
	if data, err := exec.Command("openssl", args...).CombinedOutput(); err != nil {
		t.Fatalf("test certificate: %s: %v", data, err)
	}
	roots, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	return serverCertificate{certPath, keyPath, roots}
}

type serverSetup struct {
	version                int
	group                  uint16
	cipher, alpn, features string
	count                  int
}
type testServer struct {
	cmd           *exec.Cmd
	in            io.WriteCloser
	out           *bufio.Reader
	addr          string
	echConfigList []byte
}

func launchServer(t *testing.T, certificate serverCertificate, cfg serverSetup) *testServer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, filepath.Join(referenceDir(t), "server"), certificate.cert, certificate.key,
		strconv.Itoa(cfg.version), strconv.Itoa(int(cfg.group)), cfg.cipher, cfg.alpn, cfg.features, strconv.Itoa(cfg.count))
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = in.Close()
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	})
	s := &testServer{cmd: cmd, in: in, out: bufio.NewReader(out)}
	if strings.Contains(cfg.features, "ech") {
		header, err := s.out.Peek(2)
		if err != nil {
			t.Fatal(err)
		}
		s.echConfigList = make([]byte, 2+int(binary.BigEndian.Uint16(header)))
		if _, err := io.ReadFull(s.out, s.echConfigList); err != nil {
			t.Fatal(err)
		}
	}
	if cfg.alpn != "h3" {
		port, err := s.out.ReadString('\n')
		if err != nil {
			t.Fatalf("waiting for server: %v", err)
		}
		s.addr = "127.0.0.1:" + strings.TrimSpace(port)
	}
	return s
}
func (s *testServer) dial(t *testing.T) net.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", s.addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if err = raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return raw
}
func testClientContext(t *testing.T, roots []byte) *ClientContext {
	t.Helper()
	verifier, err := cert.NewVerifier(roots)
	if err != nil {
		t.Fatal(err)
	}
	return NewClientContext(NewNaiveConfigService(), verifier, NewClientSessionCache())
}

var serverSettings = []byte{0, 0, 0, 4, 0, 0, 0, 0, 0}

func checkMetadata(t *testing.T, metadata []byte, version, suite, group uint16, resumed, compressed, alps, early bool) {
	t.Helper()
	if len(metadata) != 10 || binary.BigEndian.Uint16(metadata) != version || binary.BigEndian.Uint16(metadata[2:]) != suite ||
		binary.BigEndian.Uint16(metadata[4:]) != group || (metadata[6] != 0) != resumed || (metadata[7] != 0) != compressed ||
		(metadata[8] != 0) != alps || (metadata[9] != 0) != early {
		t.Fatalf("server metadata %x, want %04x %04x %04x resume=%v compressed=%v alps=%v early=%v", metadata, version, suite, group, resumed, compressed, alps, early)
	}
}

// TLS 1.2 False Start returns before the posted peek can finish the
// handshake. Observe the session in one network task, as a consumer of
// SSLClientSocket would, without waiting for application data.
type referenceTLSState struct {
	info        Info
	hasInfo     bool
	version     uint16
	cipher      uint16
	alpn        string
	settings    []byte
	resumed     bool
	falseStart  bool
	complete    bool
	echAccepted bool
}

func (c *Conn) referenceState() (state referenceTLSState) {
	c.context.Runner.Call(func() {
		state.hasInfo = c.GetSSLInfo(&state.info)
		state.version = c.ssl.Version()
		if cipher := c.ssl.GetCurrentCipher(); cipher != nil {
			state.cipher = cipher.ProtocolID()
		}
		state.alpn = c.NegotiatedProtocol()
		state.settings = c.PeerApplicationSettings()
		state.resumed = c.ssl.DidResume()
		state.falseStart = c.falseStart
		state.complete = c.ssl.HandshakeComplete()
		state.echAccepted = c.ssl.ECHAccepted()
	})
	return state
}

func TestTCPReference(t *testing.T) {
	referenceDir(t)
	ecdsa, rsa := generateCertificate(t, false), generateCertificate(t, true)
	for _, tc := range []struct {
		name       string
		cfg        serverSetup
		key        serverCertificate
		suite      uint16
		falseStart bool
	}{
		{"TLS13_hybrid_ALPS_Brotli_KeyUpdate", serverSetup{13, bssl.GroupX25519MLKEM768, "0x1301", "h2", "alps+brotli+update", 3}, ecdsa, 0x1301, false},
		{"ECH_hybrid_resumption", serverSetup{13, bssl.GroupX25519MLKEM768, "0x1301", "h2", "ech+alps+brotli", 2}, ecdsa, 0x1301, false},
		{"ECH_hrr_SHA384", serverSetup{13, bssl.GroupP256, "0x1302", "h2", "ech+alps+update", 2}, rsa, 0x1302, false},
		{"TLS13_hrr_P256_SHA384", serverSetup{13, bssl.GroupP256, "0x1302", "h2", "alps+update", 2}, rsa, 0x1302, false},
		{"TLS13_hrr_P384_no_ALPN", serverSetup{13, bssl.GroupP384, "0x1303", "-", "brotli", 2}, ecdsa, 0x1303, false},
		{"TLS13_X25519_ChaCha", serverSetup{13, bssl.GroupX25519, "0x1303", "http/1.1", "-", 2}, rsa, 0x1303, false},
		{"TLS12_ECDHE_RSA_GCM", serverSetup{12, bssl.GroupX25519, "ECDHE-RSA-AES128-GCM-SHA256", "h2", "-", 2}, rsa, 0xc02f, true},
		{"TLS12_ECDHE_ECDSA_GCM", serverSetup{12, bssl.GroupP256, "ECDHE-ECDSA-AES256-GCM-SHA384", "h2", "sid", 2}, ecdsa, 0xc02c, true},
		{"TLS12_ECDHE_ECDSA_ChaCha", serverSetup{12, bssl.GroupP384, "ECDHE-ECDSA-CHACHA20-POLY1305", "http/1.1", "-", 2}, ecdsa, 0xcca9, true},
		{"TLS12_ECDHE_RSA_CBC", serverSetup{12, bssl.GroupP256, "ECDHE-RSA-AES256-SHA", "http/1.1", "-", 2}, rsa, 0xc014, false},
		{"TLS12_RSA_AES128_GCM", serverSetup{12, 0, "AES128-GCM-SHA256", "http/1.1", "-", 2}, rsa, 0x009c, false},
		{"TLS12_RSA_AES256_CBC", serverSetup{12, 0, "AES256-SHA", "-", "-", 2}, rsa, 0x0035, false},
		{"TLS12_ECDHE_ECDSA_AES128_GCM", serverSetup{12, bssl.GroupX25519, "ECDHE-ECDSA-AES128-GCM-SHA256", "h2", "-", 2}, ecdsa, 0xc02b, true},
		{"TLS12_ECDHE_RSA_AES256_GCM", serverSetup{12, bssl.GroupP256, "ECDHE-RSA-AES256-GCM-SHA384", "-", "-", 2}, rsa, 0xc030, false},
		{"TLS12_ECDHE_RSA_ChaCha", serverSetup{12, bssl.GroupX25519, "ECDHE-RSA-CHACHA20-POLY1305", "h2", "-", 2}, rsa, 0xcca8, true},
		{"TLS12_ECDHE_RSA_AES128_CBC", serverSetup{12, bssl.GroupP256, "ECDHE-RSA-AES128-SHA", "h2", "-", 2}, rsa, 0xc013, false},
		{"TLS12_RSA_AES256_GCM", serverSetup{12, 0, "AES256-GCM-SHA384", "h2", "-", 2}, rsa, 0x009d, false},
		{"TLS12_RSA_AES128_CBC", serverSetup{12, 0, "AES128-SHA", "http/1.1", "sid", 2}, rsa, 0x002f, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := launchServer(t, tc.key, tc.cfg)
			client := testClientContext(t, tc.key.roots)
			for i := 0; i < tc.cfg.count; i++ {
				raw := s.dial(t)
				cfg := client.testSocketConfig(false)
				cfg.ECHConfigList = s.echConfigList
				conn := client.CreateSSLClientSocket(&base.HostStream{Conn: raw}, base.HostPortPair{Host: "proxy.example", Port: 443}, cfg)
				if err := conn.connectForTest(context.Background()); err != nil {
					t.Fatalf("handshake %d: %v", i, err)
				}
				state := conn.referenceState()
				if state.echAccepted != (s.echConfigList != nil) {
					t.Fatalf("unexpected ECH status on connection %d", i)
				}
				alpn := tc.cfg.alpn
				if alpn == "-" {
					alpn = ""
				}
				resumed := i > 0
				if state.cipher != tc.suite || state.alpn != alpn || state.resumed != resumed ||
					state.falseStart != (!resumed && tc.falseStart) {
					t.Fatalf("unexpected TLS state %04x ALPN %q resumed=%v complete=%v", state.cipher, state.alpn, state.resumed, state.complete)
				}
				info, ok := state.info, state.hasInfo
				wantStatus := 5<<20 | int(tc.suite)
				if tc.cfg.version == 13 {
					wantStatus = 6<<20 | int(tc.suite)
				}
				if !ok || info.ConnectionStatus != wantStatus {
					t.Fatalf("GetSSLInfo got %#x, %v, want %#x", info.ConnectionStatus, ok, wantStatus)
				}
				wantType := HandshakeFull
				if resumed {
					wantType = HandshakeResume
				}
				if info.HandshakeType != wantType || info.EncryptedClientHello != (s.echConfigList != nil) ||
					info.Cert == nil || info.UnverifiedCert == nil || cert.IsCertStatusError(info.CertStatus) ||
					info.IsIssuedByKnownRoot || !bytes.Equal(info.Cert.CertBuffers[0], info.UnverifiedCert.CertBuffers[0]) {
					t.Fatalf("incomplete verification or session status on handshake %d: %+v", i, info)
				}
				var signature uint16
				if tc.cfg.group != 0 {
					signature = bssl.SignECDSAP256SHA256
					if tc.key.cert == rsa.cert {
						signature = bssl.SignRSAPSSRSAESHA256
					}
				}
				if info.KeyExchangeGroup != tc.cfg.group || info.PeerSignatureAlgorithm != signature || info.EarlyDataAccepted ||
					info.CRSRootID != cert.CRSRootIDPrivatelyTrustedRoot || info.CTPolicyCompliance != cert.CTPolicyComplianceDetailsNotAvailable {
					t.Fatalf("handshake %d: group=%d signature=%#x early=%v root=%d CT=%d", i,
						info.KeyExchangeGroup, info.PeerSignatureAlgorithm, info.EarlyDataAccepted, info.CRSRootID, info.CTPolicyCompliance)
				}
				if len(info.PublicKeyHashes) != len(info.Cert.CertBuffers) {
					t.Fatal("one public key hash is required per verified certificate")
				}
				for j, der := range info.Cert.CertBuffers {
					parsed := pki.CreateParsedCertificateFromBuffer(der, pki.ParseCertificateOptions{}, nil)
					if parsed == nil || info.PublicKeyHashes[j] != sha256.Sum256(parsed.TBS.SPKITLV) {
						t.Fatal("wrong SPKI hash at index", j)
					}
				}
				info.PublicKeyHashes[0][0] ^= 1
				if conn.referenceState().info.PublicKeyHashes[0] == info.PublicKeyHashes[0] {
					t.Fatal("GetSSLInfo exposed the verifier's hash list")
				}
				wantH2Security := tc.cfg.version == 13 || tc.suite == 0xc02b || tc.suite == 0xc02c || tc.suite == 0xc02f || tc.suite == 0xc030 || tc.suite == 0xcca8 || tc.suite == 0xcca9
				if IsTLSCipherSuiteAllowedByHTTP2(ConnectionStatusToCipherSuite(info.ConnectionStatus)) != wantH2Security {
					t.Fatalf("wrong HTTP/2 security check for %#04x", tc.suite)
				}
				alps := strings.Contains(tc.cfg.features, "alps")
				if alps && !bytes.Equal(state.settings, serverSettings) {
					t.Fatal("ALPS", state.settings)
				}
				data := bytes.Repeat([]byte(fmt.Sprintf("proxy data %d\n", i)), 3300)
				if conn.WasEverUsed() {
					t.Fatal("handshake and peek counted as socket use")
				}
				if _, err := conn.Write(data[:21]); err != nil {
					t.Fatal(err)
				}
				if !conn.WasEverUsed() {
					t.Fatal("application write was not recorded")
				}
				var metadata [10]byte
				if _, err := io.ReadFull(conn, metadata[:]); err != nil {
					t.Fatalf("server state: %v", err)
				}
				state = conn.referenceState()
				if !state.complete {
					t.Fatal("unfinished handshake")
				}
				checkMetadata(t, metadata[:], state.version, tc.suite, tc.cfg.group, resumed, !resumed && strings.Contains(tc.cfg.features, "brotli"), alps, false)
				if n, err := conn.Write(data[21:]); err != nil || n != len(data)-21 {
					t.Fatal(n, err)
				}
				if err := conn.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(conn)
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("echo %d of %d: %v", len(got), len(data), err)
				}
				conn.closeForTest()
			}
			if err := s.cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHTTP11RequiredReference(t *testing.T) {
	referenceDir(t)
	keys := generateCertificate(t, false)
	for _, tc := range []serverSetup{
		{12, bssl.GroupX25519, "ECDHE-ECDSA-AES128-GCM-SHA256", "h2", "fallback", 3},
		{13, bssl.GroupX25519, "0x1301", "h2", "fallback+alps", 3},
	} {
		t.Run(strconv.Itoa(tc.version), func(t *testing.T) {
			server := launchServer(t, keys, tc)
			client := testClientContext(t, keys.roots)
			for i, want := range []string{"h2", "http/1.1", "h2"} {
				raw := server.dial(t)
				conn, err := client.ConnectWithHTTP11(context.Background(), raw, "proxy.example", 443, i == 1)
				if err != nil {
					t.Fatalf("handshake %d: %v", i, err)
				}
				state := conn.referenceState()
				if state.alpn != want || state.resumed != (i != 0) {
					t.Fatalf("handshake %d ALPN %q resumed %v", i, state.alpn, state.resumed)
				}
				var settings []byte
				if tc.version == 13 && want == "h2" {
					settings = serverSettings
				}
				if !bytes.Equal(state.settings, settings) {
					t.Fatalf("handshake %d ALPS %x", i, state.settings)
				}
				readAndCloseServerState(t, conn)
			}
			if err := server.cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTCPKeyUsageReference(t *testing.T) {
	referenceDir(t)
	signOnly := generateCertificateWithKeyUsage(t, true, "digitalSignature,keyCertSign")
	encryptOnly := generateCertificateWithKeyUsage(t, true, "keyEncipherment,keyCertSign")
	for _, tc := range []struct {
		name      string
		config    serverSetup
		cert      serverCertificate
		wantAlert bool
	}{
		{"TLS12_RSA", serverSetup{12, 0, "AES128-GCM-SHA256", "http/1.1", "expect-failure", 1}, signOnly, false},
		{"TLS12_ECDHE_RSA", serverSetup{12, bssl.GroupX25519, "ECDHE-RSA-AES128-GCM-SHA256", "h2", "expect-failure", 1}, encryptOnly, false},
		{"TLS13_RSA", serverSetup{13, bssl.GroupX25519, "0x1301", "h2", "expect-failure", 1}, encryptOnly, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := launchServer(t, tc.cert, tc.config)
			raw := s.dial(t)
			_, err := testClientContext(t, tc.cert.roots).Connect(context.Background(), raw, "proxy.example", 443)
			_ = raw.Close()
			if !errors.Is(err, bssl.SSL_R_KEY_USAGE_BIT_INCORRECT) || base.MapSystemError(err) != base.ERR_SSL_KEY_USAGE_INCOMPATIBLE {
				t.Fatalf("key usage error %v mapped to %v", err, base.MapSystemError(err))
			}
			var alert *bssl.AlertError
			if errors.As(err, &alert) != tc.wantAlert || alert != nil && (alert.Remote || alert.Alert != bssl.SSL_AD_ILLEGAL_PARAMETER) {
				t.Fatalf("alert %v, want illegal_parameter: %v", alert, tc.wantAlert)
			}
			if err := s.cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTCPECHFallbackReference(t *testing.T) {
	referenceDir(t)
	credentials := generateCertificate(t, false)
	for _, tc := range []struct {
		name, publicName, features string
		want                       base.NetError
	}{
		{"authenticated", "proxy.example", "ech-retry", base.ERR_ECH_NOT_NEGOTIATED},
		{"invalid", "cover.example", "ech+expect-failure", base.ERR_ECH_FALLBACK_CERTIFICATE_INVALID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := launchServer(t, credentials, serverSetup{13, bssl.GroupX25519, "0x1301", "h2", tc.features, 1})
			client := testClientContext(t, credentials.roots)
			cfg := client.testSocketConfig(false)
			// Offer a stale config ID. Only the public name in the first case
			// matches the certificate. Neither certificate covers the origin.
			cfg.ECHConfigList = bytes.Replace(s.echConfigList, []byte("cover.example"), []byte(tc.publicName), 1)
			cfg.ECHConfigList[6]++ // list length, version and config length precede config_id
			conn := client.CreateSSLClientSocket(&base.HostStream{Conn: s.dial(t)}, base.HostPortPair{Host: "origin.example", Port: 443}, cfg)
			err := conn.connectForTest(context.Background())
			defer conn.closeForTest()
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			var usedOverride, connected bool
			var retry []byte
			conn.context.Runner.Call(func() {
				usedOverride, connected = conn.usedECHNameOverride, conn.IsConnected()
				retry = conn.GetECHRetryConfigs()
			})
			if !usedOverride || connected || bytes.Equal(retry, s.echConfigList) != (tc.want == base.ERR_ECH_NOT_NEGOTIATED) {
				t.Fatalf("ECH override=%v connected=%v retry=%x", usedOverride, connected, retry)
			}
			if err := s.cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTCPRejectReference(t *testing.T) {
	referenceDir(t)
	credentials := generateCertificate(t, false)
	for _, tc := range []struct {
		name, host, features string
		roots                []byte
		want                 error
	}{
		{"host", "wrong.example", "-", credentials.roots, base.ERR_CERT_COMMON_NAME_INVALID},
		{"untrusted", "proxy.example", "brotli", nil, base.ERR_CERT_AUTHORITY_INVALID},
		{"certreq", "proxy.example", "certreq", credentials.roots, ErrClientAuthCertNeeded},
		{"certreq12", "proxy.example", "certreq", credentials.roots, ErrClientAuthCertNeeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setup := serverSetup{13, bssl.GroupX25519, "0x1301", "h2", tc.features + "+expect-failure", 1}
			if tc.name == "certreq12" {
				setup.version = 12
				setup.cipher = "ECDHE-ECDSA-AES128-GCM-SHA256"
			}
			s := launchServer(t, credentials, setup)
			raw := s.dial(t)
			_, err := testClientContext(t, tc.roots).Connect(context.Background(), raw, tc.host, 443)
			_ = raw.Close()
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if err := s.cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The selected proxy transport may wrap its remote TCP address.
type peerAddressConn struct {
	net.Conn
	ip string
}

func (c peerAddressConn) RemoteAddr() net.Addr {
	if c.ip == "" {
		return nil
	}
	return &net.TCPAddr{IP: net.ParseIP(c.ip), Port: 443}
}

func readAndCloseServerState(t *testing.T, c *Conn) {
	t.Helper()
	var metadata [10]byte
	if _, err := io.ReadFull(c, metadata[:]); err != nil {
		t.Fatal(err)
	}
	state := c.referenceState()
	if state.resumed != (metadata[6] != 0) || !state.complete {
		t.Fatalf("unexpected metadata %x", metadata)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(c); err != nil || len(b) > 0 {
		t.Fatalf("shutdown: %x %v", b, err)
	}
	c.closeForTest()
}

func TestTCPReferenceSessionIsolation(t *testing.T) {
	referenceDir(t)
	for _, tc := range []struct {
		name  string
		setup serverSetup
		rsa   bool
	}{
		{"RSA", serverSetup{12, 0, "AES128-GCM-SHA256", "http/1.1", "no-sni", 10}, true},
		{"ECDHE", serverSetup{12, bssl.GroupX25519, "ECDHE-ECDSA-AES128-GCM-SHA256", "h2", "no-sni", 10}, false},
		{"TLS13", serverSetup{13, bssl.GroupX25519, "0x1301", "h2", "no-sni", 10}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys := generateCertificate(t, tc.rsa)
			s := launchServer(t, keys, tc.setup)
			client := testClientContext(t, keys.roots)
			other := testClientContext(t, keys.roots)
			key, differentKey := base.CreateTransient(), base.CreateTransient()
			sameKey := key
			const first, second = "192.0.2.1", "192.0.2.2"
			for i, it := range []struct {
				c      *ClientContext
				key    base.NetworkAnonymizationKey
				port   uint16
				ip     string
				resume bool
			}{
				{client, key, 443, first, false},
				{client, differentKey, 443, first, false},
				{client, sameKey, 443, first, true},
				{client, differentKey, 443, first, true},
				{client, key, 443, first, true},
				{client, key, 443, second, !tc.rsa},
				{other, key, 443, first, false},
				{client, key, 8443, first, false},
				{client, key, 443, "", !tc.rsa},
				{client, key, 443, first, true},
			} {
				raw := peerAddressConn{s.dial(t), it.ip}
				cfg := it.c.testSocketConfig(false)
				cfg.NetworkAnonymizationKey = it.key
				server := base.HostPortPair{Host: "127.0.0.1", Port: it.port}
				conn := it.c.CreateSSLClientSocket(&base.HostStream{Conn: raw}, server, cfg)
				if err := conn.connectForTest(context.Background()); err != nil {
					conn.closeForTest()
					t.Fatalf("handshake %d: %v", i, err)
				}
				if resumed := conn.referenceState().resumed; resumed != it.resume {
					t.Fatalf("handshake %d: resumed=%v", i, resumed)
				}
				readAndCloseServerState(t, conn)
			}
			if err := s.cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTCPReverifyReference(t *testing.T) {
	referenceDir(t)
	keys := generateCertificate(t, false)
	for _, tc := range []serverSetup{
		{13, bssl.GroupX25519, "0x1301", "h2", "fail-resume", 2},
		{12, bssl.GroupX25519, "ECDHE-ECDSA-AES128-GCM-SHA256", "h2", "fail-resume", 2},
	} {
		t.Run(strconv.Itoa(tc.version), func(t *testing.T) {
			s := launchServer(t, keys, tc)
			client := testClientContext(t, keys.roots)
			raw := s.dial(t)
			received := make(chan struct{}, 4)
			cfg := client.observeTestTickets(raw, func(*bssl.Session) { received <- struct{}{} })
			conn := cfg.Conn
			if err := conn.connectAndWait(context.Background()); err != nil {
				t.Fatal(err)
			}
			// Wait for the session before issuing the first application read.
			need := 1
			if tc.version == 13 {
				need = 2
			}
			for i := 0; i < need; i++ {
				select {
				case <-received:
				case <-time.After(3 * time.Second):
					t.Fatal("post-handshake peek missed a session")
				}
			}
			readAndCloseServerState(t, conn)
			raw = s.dial(t)
			cfg = client.tlsConfig(raw, "proxy.example", 443, false)
			if cfg.ssl.GetSession() == nil {
				t.Fatal("missing resumption session")
			}
			if tc.version == 13 {
				second := client.tlsConfig(raw, "proxy.example", 443, false)
				third := client.tlsConfig(raw, "proxy.example", 443, false)
				if second.ssl.GetSession() == nil || second.ssl.GetSession() == cfg.ssl.GetSession() || third.ssl.GetSession() != nil {
					t.Fatal("tickets were not single use")
				}
			}
			// Change the verification name after selecting the session. Keep the
			// original SNI and the certificate callback bound to this socket.
			cfg.hostAndPort.Host = "different.example"
			err := cfg.connectAndWait(context.Background())
			state := cfg.referenceState()
			info, ok := state.info, state.hasInfo
			cfg.closeForTest()
			if !errors.Is(err, base.ERR_CERT_COMMON_NAME_INVALID) {
				t.Fatalf("resumed without re-verification: %v", err)
			}
			if !ok || info.HandshakeType != HandshakeResume || info.UnverifiedCert == nil ||
				info.CertStatus&cert.CERT_STATUS_COMMON_NAME_INVALID == 0 {
				t.Fatalf("lost resumed certificate failure: %+v", info)
			}
			if err = s.cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTCPStatusReference(t *testing.T) {
	referenceDir(t)
	keys := generateCertificate(t, false)
	for _, tc := range []serverSetup{
		{12, bssl.GroupP256, "ECDHE-ECDSA-AES128-GCM-SHA256", "h2", "status", 2},
		{13, bssl.GroupX25519, "0x1301", "h2", "status+brotli", 2},
	} {
		t.Run(strconv.Itoa(tc.version), func(t *testing.T) {
			s := launchServer(t, keys, tc)
			client := testClientContext(t, keys.roots)
			for i := 0; i < tc.count; i++ {
				raw := s.dial(t)
				cfg := client.tlsConfig(raw, "proxy.example", 443, false)
				verify := cfg.CustomVerifyCallback
				var verification []error
				cfg.CustomVerifyCallback = func(ctx context.Context, tls *bssl.Conn, outAlert *byte) error {
					ocsp, scts := tls.Get0OCSPResponse(), tls.Get0SignedCertTimestampList()
					if !bytes.Equal(ocsp, []byte{0x30, 3, 10, 1, 3}) || !bytes.Equal(scts, []byte{0, 3, 0, 1, 1}) {
						return fmt.Errorf("connection %d ocsp=%x scts=%x", i, ocsp, scts)
					}
					err := verify(ctx, tls, outAlert)
					verification = append(verification, err)
					return err
				}
				conn := cfg.Conn
				if err := conn.connectAndWait(context.Background()); err != nil {
					t.Fatal(err)
				}
				// A miss suspends and then resumes BoringSSL. The same chain,
				// stapled response and SCT list on resumption should hit the cache.
				resumed := conn.referenceState().resumed
				if i == 0 && (len(verification) != 2 || verification[0] != bssl.ErrWantCertificateVerify || verification[1] != nil) ||
					i > 0 && (len(verification) != 1 || verification[0] != nil) || resumed != (i > 0) {
					t.Fatalf("connection %d verification=%v resumed=%v", i, verification, resumed)
				}
				readAndCloseServerState(t, conn)
			}
			if err := s.cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
