package ssl

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"reflect"
	"strings"
	"testing"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/quic/crypto"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

type trafficKey struct {
	suite uint16
	data  []byte
}

type quicRecording struct {
	core.SSLQUICMethod
	session     *core.Session
	flight      [4][]byte
	read, write [4]trafficKey
}

func (q *quicRecording) SetReadSecret(conn *bssl.Conn, level bssl.EncryptionLevel, cipher *bssl.Cipher, secret []byte) bool {
	q.read[level] = trafficKey{cipher.ProtocolID(), bytes.Clone(secret)}
	return q.SSLQUICMethod.SetReadSecret(conn, level, cipher, secret)
}

func (q *quicRecording) SetWriteSecret(conn *bssl.Conn, level bssl.EncryptionLevel, cipher *bssl.Cipher, secret []byte) bool {
	q.write[level] = trafficKey{cipher.ProtocolID(), bytes.Clone(secret)}
	return q.SSLQUICMethod.SetWriteSecret(conn, level, cipher, secret)
}

func (q *quicRecording) AddHandshakeData(_ *bssl.Conn, level bssl.EncryptionLevel, data []byte) bool {
	q.flight[level] = append(q.flight[level], data...)
	return true
}

func readQUICFrame(t *testing.T, s *testServer) (byte, bssl.EncryptionLevel, uint16, []byte) {
	t.Helper()
	var header [8]byte
	if _, err := io.ReadFull(s.out, header[:]); err != nil {
		t.Fatalf("read frame: %v", err)
	}
	n := binary.BigEndian.Uint32(header[4:])
	if n > 1<<20 {
		t.Fatal("oversized test frame")
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(s.out, data); err != nil {
		t.Fatalf("read data: %v", err)
	}
	return header[0], bssl.EncryptionLevel(header[1]), binary.BigEndian.Uint16(header[2:]), data
}

// Standalone handshake tests do not create an HTTP/3 session pool.
func (c *ClientContext) testQUICConfig(allowedHosts map[string]struct{}) *core.CryptoClientConfig {
	proof := crypto.NewProofVerifierChromium(c.certVerifier, allowedHosts, c.certificateTime)
	config := core.NewCryptoClientConfig(proof, new(qcrypto.ClientSessionCache))
	config.PreferredGroups = c.sslConfigService.GetSSLContextConfig().GetSupportedGroups(false)
	config.ClientKeyShares = c.sslConfigService.GetSSLContextConfig().GetSupportedGroups(true)
	config.ALPSUseNewCodepoint = true
	ConfigureCertificateCompression(config.TLS)
	return config
}

// Only CRYPTO frame delivery uses the pipe. The session installs keys and
// processes both cached and negotiated transport parameters as usual.
const quicPeerID = "\x01\x02\x03\x04\x05\x06\x07\x08"

func initQUICHandshake(t testing.TB, cfg *core.CryptoClientConfig, host string, sslConfig qcrypto.SSLConfig, callbacks *quicRecording) (*core.TLSClientHandshaker, *bssl.Config, *qcrypto.ResumptionState) {
	t.Helper()
	random := core.NewQuicheRandom(nil)
	runner := chromium.NewSingleThreadTaskExecutor().TaskRunner()
	session, err := core.NewConnection(new(helloSocket), quicPeerID, random, runner)
	if err != nil {
		t.Fatal(err)
	}
	quicConfig := core.NewQuicConfig()
	core.NewSpdySession(session, &quicConfig)
	verifyContext := &qcrypto.ProofVerifyContext{CertVerifyFlags: cert.VerifyDisableNetworkFetches}
	if err := session.CreateQuicCryptoClientStream(qcrypto.NewServerID(host, 443), verifyContext, cfg, sslConfig); err != nil {
		t.Fatal(err)
	}
	if err := session.Initialize(nil); err != nil {
		t.Fatal(err)
	}
	h := &session.GetMutableCryptoStream().TLSClientHandshaker
	callbacks.session = session
	h.SSL.SetQUICMethod(callbacks)
	var config *bssl.Config
	var cached *qcrypto.ResumptionState
	err = h.CryptoConnect(context.Background(), func(options *bssl.Config, state *qcrypto.ResumptionState) error {
		config, cached = options, state
		// Pause before the first flight so the reference can override
		// extension permutation and record client certificate callbacks.
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return h, config, cached
}

func exchangeQUIC(t *testing.T, s *testServer, client *core.TLSClientHandshaker, rec *quicRecording, early bool) []byte {
	t.Helper()
	var server quicRecording
	for {
		tag, level, suite, data := readQUICFrame(t, s)
		switch tag {
		case 'R':
			server.read[level] = trafficKey{suite, data}
		case 'W':
			server.write[level] = trafficKey{suite, data}
		case 'H':
			for len(data) > 0 {
				// Deliberately fragment both message headers and bodies.
				n := 11
				if len(data) < n {
					n = len(data)
				}
				if !client.ProcessInput(data[:n], core.QuicEncryptionLevel(level)) {
					t.Fatalf("TLS rejected CRYPTO input at level %d", level)
				}
				if err := rec.session.Err(); err != nil {
					t.Fatalf("handshake input level %d: %v", level, err)
				}
				data = data[n:]
			}
		case 'A':
			t.Fatalf("remote alert at level %d: %d", level, suite)
		case 'N':
			pending := rec.flight[level]
			if len(pending) == 0 {
				t.Fatalf("missing handshake flight for level %d", level)
			}
			buf := []byte{byte(level)}
			buf = binary.BigEndian.AppendUint32(buf, uint32(len(pending)))
			buf = append(buf, pending...)
			if _, err := s.in.Write(buf); err != nil {
				t.Fatal(err)
			}
			rec.flight[level] = nil
		case 'D':
			if !client.SSL.HandshakeComplete() || client.SSL.ReadLevel() != bssl.EncryptionApplication || client.SSL.WriteLevel() != bssl.EncryptionApplication {
				t.Fatal("client handshake not complete")
			}
			for _, level := range []bssl.EncryptionLevel{bssl.EncryptionEarlyData, bssl.EncryptionHandshake, bssl.EncryptionApplication} {
				if level == bssl.EncryptionEarlyData && !early {
					continue
				}
				if level != bssl.EncryptionEarlyData {
					if len(rec.read[level].data) == 0 || rec.read[level].suite != server.write[level].suite || !bytes.Equal(rec.read[level].data, server.write[level].data) {
						t.Fatalf("read traffic secret mismatch at level %d", level)
					}
				}
				if len(rec.write[level].data) == 0 || rec.write[level].suite != server.read[level].suite || !bytes.Equal(rec.write[level].data, server.read[level].data) {
					t.Fatalf("write traffic secret mismatch at level %d", level)
				}
			}
			return data
		default:
			t.Fatalf("unexpected reference frame %q", tag)
		}
	}
}

func newProofRunner(t *testing.T) *chromium.SingleThreadTaskRunner {
	t.Helper()
	executor := chromium.NewSingleThreadTaskExecutor()
	go executor.Run()
	runner := executor.TaskRunner()
	t.Cleanup(runner.Close)
	return runner
}

func startProof(runner *chromium.SingleThreadTaskRunner, verify qcrypto.ProofVerifier, host string, ctx context.Context, chain [][]byte, ocsp, scts []byte, callback func(error)) (rv error) {
	vc := qcrypto.ProofVerifyContext{CertVerifyFlags: cert.VerifyDisableNetworkFetches, Runner: runner}
	runner.Call(func() { _, rv = verify.VerifyCertChain(ctx, host, 443, chain, ocsp, scts, &vc, nil, callback) })
	return
}

// The standalone reference exchange has no QUIC session loop to receive
// pending verification. Wait only in the test driver, using the real callback.
func waitForProof(runner *chromium.SingleThreadTaskRunner, verify qcrypto.ProofVerifier, host string, ctx context.Context, chain [][]byte, ocsp, scts []byte) error {
	done := make(chan error, 1)
	err := startProof(runner, verify, host, ctx, chain, ocsp, scts, func(err error) { done <- err })
	if err != base.ERR_IO_PENDING {
		return err
	}
	select {
	case result := <-done:
		return result
	case <-ctx.Done():
		return ctx.Err()
	}
}

type synchronousProofVerifier struct {
	qcrypto.ProofVerifier
	runner *chromium.SingleThreadTaskRunner
}

func (v synchronousProofVerifier) VerifyCertChain(ctx context.Context, host string, port uint16, chain [][]byte, ocsp, scts []byte, vc *qcrypto.ProofVerifyContext, _ *byte, _ func(error)) (func(), error) {
	if port != 443 || vc.CertVerifyFlags != cert.VerifyDisableNetworkFetches {
		return nil, base.ERR_INVALID_ARGUMENT
	}
	return nil, waitForProof(v.runner, v.ProofVerifier, host, ctx, chain, ocsp, scts)
}

func TestQUICReference(t *testing.T) {
	referenceDir(t)
	credentials := generateCertificate(t, false)
	for _, tc := range []struct {
		name  string
		cfg   serverSetup
		suite uint16
	}{
		{"client_cert_request", serverSetup{13, bssl.GroupX25519, "0x1301", "h3", "alps+certreq", 1}, 0x1301},
		{"client_cert_authorities", serverSetup{13, bssl.GroupX25519, "0x1301", "h3", "alps+certreq+canames", 1}, 0x1301},
		{"hybrid_resumption", serverSetup{13, bssl.GroupX25519MLKEM768, "0x1301", "h3", "alps+brotli", 3}, 0x1301},
		{"ECH_hybrid_0RTT", serverSetup{13, bssl.GroupX25519MLKEM768, "0x1301", "h3", "ech+alps+brotli+early", 3}, 0x1301},
		{"ECH_hrr_0RTT", serverSetup{13, bssl.GroupP256, "0x1302", "h3", "ech+alps+early", 2}, 0x1302},
		{"hybrid_0RTT", serverSetup{13, bssl.GroupX25519MLKEM768, "0x1301", "h3", "alps+brotli+early", 3}, 0x1301},
		{"hrr_0RTT", serverSetup{13, bssl.GroupP256, "0x1302", "h3", "alps+brotli+early", 2}, 0x1302},
		{"rejected_0RTT", serverSetup{13, bssl.GroupX25519, "0x1303", "h3", "alps+early+reject", 3}, 0x1303},
	} {
		t.Run(tc.name, func(t *testing.T) {
			features := tc.cfg.features
			s := launchServer(t, credentials, tc.cfg)
			runner := newProofRunner(t)
			clientContext := testClientContext(t, credentials.roots)
			config := clientContext.testQUICConfig(map[string]struct{}{"proxy.example": {}})
			config.ProofVerifier = synchronousProofVerifier{config.ProofVerifier, runner}
			params := []byte{4, 2, 0x60, 0, 9, 1, 3, 0, 8}
			params = append(params, quicPeerID...)
			params = append(params, 15, 8)
			params = append(params, quicPeerID...)
			peerParams, err := core.ParseTransportParameters(core.IsServer, params)
			if err != nil {
				t.Fatal(err)
			}
			state := []byte{4, 2, 1, 0}
			token := []byte{1, 2, 3, 4, 5, 6}
			for i := 0; i < tc.cfg.count; i++ {
				rec := new(quicRecording)
				sslConfig := GetQUICSSLConfig(clientContext.sslConfigService, clientContext.getEchMode("proxy.example"), s.echConfigList)
				client, tlsConfig, cached := initQUICHandshake(t, config, "proxy.example", sslConfig, rec)
				request := tlsConfig.CertCallback
				if request == nil {
					t.Fatal("QUIC client certificate callback not installed")
				}
				requests := 0
				tlsConfig.CertCallback = func(tls *bssl.Conn) error {
					requests++
					names := client.SSL.Get0ServerRequestedCAs()
					if strings.Contains(features, "canames") {
						const prefix = "\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01"
						if len(names) != 2 || string(names[0]) != prefix+"A" || string(names[1]) != prefix+"B" {
							t.Fatalf("requested CAs %x", names)
						}
					} else if len(names) != 0 {
						t.Fatalf("unexpected requested CAs %x", names)
					}
					return request(tls)
				}
				resumed := i != 0
				if resumed {
					if cached == nil || !reflect.DeepEqual(cached.TransportParams, peerParams) || !bytes.Equal(cached.ApplicationState, state) || !bytes.Equal(cached.Token, token) {
						t.Fatalf("cached state not restored on connection %d", i)
					}
				}
				offered := resumed && strings.Contains(features, "early") && !(i > 1 && strings.Contains(features, "reject"))
				early := offered && tc.cfg.group != bssl.GroupP256 && !strings.Contains(features, "reject")
				client.AdvanceHandshake()
				if err := rec.session.Err(); err != nil {
					t.Fatal(err)
				}
				if offered != client.SSL.InEarlyData() || offered != (len(rec.write[bssl.EncryptionEarlyData].data) > 0) {
					t.Fatalf("0-RTT offer: %v, want %v on connection %d", client.SSL.InEarlyData(), offered, i)
				}
				if i%2 != 0 {
					client.SetServerApplicationStateForResumption(state)
				}
				metadata := exchangeQUIC(t, s, client, rec, early)
				if client.SSL.ECHAccepted() != (s.echConfigList != nil) {
					t.Fatalf("unexpected ECH status on connection %d", i)
				}
				wantRequests := 0
				if strings.Contains(features, "certreq") {
					wantRequests = 1
				}
				if requests != wantRequests || client.SSL.Get0ServerRequestedCAs() != nil {
					t.Fatalf("certificate requests %d, want %d, retained CAs %x", requests, wantRequests, client.SSL.Get0ServerRequestedCAs())
				}
				if !bytes.Equal(client.SSL.PeerTransportParameters(), params) || client.SSL.GetCurrentCipher().ProtocolID() != tc.suite || client.SSL.NegotiatedProtocol() != "h3" ||
					client.SSL.DidResume() != resumed || client.SSL.EarlyDataAccepted() != early || !bytes.Equal(client.SSL.PeerApplicationSettings(), serverSettings) {
					t.Fatalf("unexpected handshake result %04x %q resumed=%v early=%v params=%x alps=%x",
						client.SSL.GetCurrentCipher().ProtocolID(), client.SSL.NegotiatedProtocol(), client.SSL.DidResume(), client.SSL.EarlyDataAccepted(), client.SSL.PeerTransportParameters(), client.SSL.PeerApplicationSettings())
				}
				checkMetadata(t, metadata, bssl.TLS13, tc.suite, tc.cfg.group, resumed, !resumed && strings.Contains(features, "brotli"), true, early)
				if i%2 == 0 {
					client.SetServerApplicationStateForResumption(state)
				}
				client.OnNewTokenReceived(token)
				client.Close()
			}
			if err := s.cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
