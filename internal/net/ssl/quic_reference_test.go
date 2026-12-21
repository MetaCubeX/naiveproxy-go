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
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

type trafficKey struct {
	suite uint16
	data  []byte
}

type quicRecording struct {
	flight      [4][]byte
	read, write [4]trafficKey
}

func (q *quicRecording) SetReadSecret(level bssl.EncryptionLevel, suite uint16, secret []byte) error {
	q.read[level] = trafficKey{suite, bytes.Clone(secret)}
	return nil
}

func (q *quicRecording) SetWriteSecret(level bssl.EncryptionLevel, suite uint16, secret []byte) error {
	q.write[level] = trafficKey{suite, bytes.Clone(secret)}
	return nil
}

func (q *quicRecording) AddHandshakeData(level bssl.EncryptionLevel, data []byte) error {
	q.flight[level] = append(q.flight[level], data...)
	return nil
}

func (q *quicRecording) FlushFlight() error { return nil }

func (q *quicRecording) SendAlert(level bssl.EncryptionLevel, alert uint8) error { return nil }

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

func initQUICHandshake(h *core.TLSClientHandshaker, cfg *qcrypto.ClientConfig, params []byte, callbacks *quicRecording) (*bssl.Config, *qcrypto.ResumptionState, error) {
	if err := h.Initialize(cfg, callbacks); err != nil {
		return nil, nil, err
	}
	return h.ConfigureSSL(params)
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
				if err := client.ProcessInput(data[:n], core.QuicEncryptionLevel(level)); err != nil {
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
			if !client.HandshakeComplete() || client.ReadLevel() != bssl.EncryptionApplication || client.WriteLevel() != bssl.EncryptionApplication {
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

func startProof(runner *chromium.SingleThreadTaskRunner, verify qcrypto.VerifyPeerAsync, ctx context.Context, chain [][]byte, ocsp, scts []byte, callback func(error)) (rv error) {
	runner.Call(func() { _, rv = verify(ctx, runner, chain, ocsp, scts, callback) })
	return
}

// The standalone reference exchange has no QUIC session loop to receive
// pending verification. Wait only in the test driver, using the real callback.
func waitForProof(runner *chromium.SingleThreadTaskRunner, verify qcrypto.VerifyPeerAsync, ctx context.Context, chain [][]byte, ocsp, scts []byte) error {
	done := make(chan error, 1)
	err := startProof(runner, verify, ctx, chain, ocsp, scts, func(err error) { done <- err })
	if err != bssl.ErrWantCertificateVerify {
		return err
	}
	select {
	case result := <-done:
		return result
	case <-ctx.Done():
		return ctx.Err()
	}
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
			contextCache := testClientContext(t, credentials.roots).NewQUICCryptoConfig(map[string]struct{}{"proxy.example": {}})
			params := []byte{4, 2, 0x60, 0}
			peerParams, err := core.ParseTransportParameters(params, true)
			if err != nil {
				t.Fatal(err)
			}
			state := []byte{4, 2, 1, 0}
			token := []byte{1, 2, 3, 4, 5, 6}
			for i := 0; i < tc.cfg.count; i++ {
				rec := new(quicRecording)
				// Constructing a configuration cannot consume a ticket or token.
				_ = contextCache.ForServer("proxy.example", 443)
				config := contextCache.ForEndpoint("proxy.example", 443, s.echConfigList)
				verify := config.VerifyPeerAsync
				config.VerifyPeerAsync = func(ctx context.Context, _ *chromium.SingleThreadTaskRunner, chain [][]byte, ocsp, scts []byte, _ func(error)) (func(), error) {
					return nil, waitForProof(runner, verify, ctx, chain, ocsp, scts)
				}
				client := new(core.TLSClientHandshaker)
				tlsConfig, cached, err := initQUICHandshake(client, config, []byte{4, 2, 0x40, 64}, rec)
				if err != nil {
					t.Fatal(err)
				}
				request := tlsConfig.ClientCertRequested
				if request == nil {
					t.Fatal("QUIC client certificate callback not installed")
				}
				requests := 0
				tlsConfig.ClientCertRequested = func() error {
					requests++
					names := client.Get0ServerRequestedCAs()
					if strings.Contains(features, "canames") {
						const prefix = "\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01"
						if len(names) != 2 || string(names[0]) != prefix+"A" || string(names[1]) != prefix+"B" {
							t.Fatalf("requested CAs %x", names)
						}
					} else if len(names) != 0 {
						t.Fatalf("unexpected requested CAs %x", names)
					}
					return request()
				}
				resumed := i != 0
				if resumed {
					if cached == nil || !reflect.DeepEqual(cached.TransportParams, peerParams) || !bytes.Equal(cached.ApplicationState, state) || !bytes.Equal(cached.Token, token) {
						t.Fatalf("cached state not restored on connection %d", i)
					}
				}
				offered := resumed && strings.Contains(features, "early") && !(i > 1 && strings.Contains(features, "reject"))
				early := offered && tc.cfg.group != bssl.GroupP256 && !strings.Contains(features, "reject")
				if err := client.Start(context.Background()); err != nil {
					t.Fatal(err)
				}
				if offered != client.InEarlyData() || offered != (len(rec.write[bssl.EncryptionEarlyData].data) > 0) {
					t.Fatalf("0-RTT offer: %v, want %v on connection %d", client.InEarlyData(), offered, i)
				}
				if i%2 != 0 {
					client.SetServerApplicationStateForResumption(state)
				}
				metadata := exchangeQUIC(t, s, client, rec, early)
				if client.ECHAccepted() != (s.echConfigList != nil) {
					t.Fatalf("unexpected ECH status on connection %d", i)
				}
				wantRequests := 0
				if strings.Contains(features, "certreq") {
					wantRequests = 1
				}
				if requests != wantRequests || client.Get0ServerRequestedCAs() != nil {
					t.Fatalf("certificate requests %d, want %d, retained CAs %x", requests, wantRequests, client.Get0ServerRequestedCAs())
				}
				if !bytes.Equal(client.PeerTransportParameters(), params) || client.CipherSuite() != tc.suite || client.NegotiatedProtocol() != "h3" ||
					client.DidResume() != resumed || client.EarlyDataAccepted() != early || !bytes.Equal(client.PeerApplicationSettings(), serverSettings) {
					t.Fatalf("unexpected handshake result %04x %q resumed=%v early=%v params=%x alps=%x",
						client.CipherSuite(), client.NegotiatedProtocol(), client.DidResume(), client.EarlyDataAccepted(), client.PeerTransportParameters(), client.PeerApplicationSettings())
				}
				checkMetadata(t, metadata, bssl.TLS13, tc.suite, tc.cfg.group, resumed, !resumed && strings.Contains(features, "brotli"), true, early)
				if i%2 == 0 {
					client.SetServerApplicationStateForResumption(state)
				}
				client.OnNewTokenReceived(token)
				if err := client.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
