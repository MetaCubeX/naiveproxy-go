package core

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

var testQUICMethod sslQUICMethod

func initialTestHandshaker(t *testing.T) *TLSClientHandshaker {
	t.Helper()
	return testHandshakerFor(t, testProxyKey(443), testClientConfig(), qcrypto.SSLConfig{})
}

func testHandshakerFor(t *testing.T, key SessionKey, cfg *CryptoClientConfig, sslConfig qcrypto.SSLConfig) *TLSClientHandshaker {
	t.Helper()
	local, remote := net.Pipe()
	t.Cleanup(func() { local.Close(); remote.Close() })
	s, err := newRunningSessionPool(t).newTestClientSession(local, key, false, cfg, sslConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Initialize(nil); err != nil {
		t.Fatal(err)
	}
	h := &s.cryptoStream.TLSClientHandshaker
	t.Cleanup(func() { h.Close() })
	return h
}

func TestTLSClientConfigOrder(t *testing.T) {
	cfg := testClientConfig()
	key := testProxyKey(443)
	var sslConfig qcrypto.SSLConfig
	key.ServerID.Host = strings.Repeat("s", 256)
	sslConfig.TrustAnchorIDs = []byte{3, 1}
	h := testHandshakerFor(t, key, cfg, sslConfig)
	if err := h.CryptoConnect(context.Background(), nil); err != base.ERR_QUIC_HANDSHAKE_FAILED {
		t.Fatalf("early SNI failure: %v", err)
	}
	if len(key.ServerID.Host) != 256 || h.sessionCache != cfg.SessionCache || h.SSL == nil || h.SSL.GetSession() != nil {
		t.Fatal("SNI failure must follow SSL_new and leave the caller configuration intact")
	}

	key.ServerID.Host = "proxy.example"
	h = testHandshakerFor(t, key, cfg, sslConfig)
	// Changing the caller's settings after construction cannot change this SSL.
	sslConfig.TrustAnchorIDs[0] = 1
	err := h.CryptoConnect(context.Background(), nil)
	e, ok := err.(*ConnectionError)
	if !ok || e.internal != qHandshakeFailed || e.Reason != "Client failed to set TLS Trust Anchor IDs" {
		t.Fatalf("invalid anchor list: %v", err)
	}
	if h.sessionCache != cfg.SessionCache || h.SSL == nil || connectionFromSSL(h.SSL).delegate != h || cfg.TLS.NewSessionCallback == nil || cfg.TLS.CustomVerifyCallback == nil || cfg.TLS.CertCallback == nil {
		t.Fatal("anchor validation must follow SSL_new without mutating the context")
	}
}

func TestQUICMethodUsesCallingSSL(t *testing.T) {
	cfg := testClientConfig()
	first := testHandshakerFor(t, testProxyKey(443), cfg, qcrypto.SSLConfig{})
	second := testHandshakerFor(t, testProxyKey(8443), cfg, qcrypto.SSLConfig{})
	for _, h := range []*TLSClientHandshaker{first, second} {
		if err := h.CryptoConnect(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		if h.session.cryptoStream.substreams[initialData].sendBuffer.streamOffset == 0 {
			t.Fatal("ClientHello was not delivered to its crypto stream")
		}
	}
	if !first.ProcessInput([]byte{20, 0, 0, 0}, initial) || first.lastTLSAlert == nil {
		t.Fatal("missing alert on the connection that received an unexpected Finished")
	}
	if second.lastTLSAlert != nil || second.Err() != nil {
		t.Fatal("a shared SSL_CTX delivered an alert to a different connection")
	}
}

func TestTLSProcessInput(t *testing.T) {
	start := func(t *testing.T) *TLSClientHandshaker {
		t.Helper()
		h := initialTestHandshaker(t)
		if err := h.CryptoConnect(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		return h
	}
	t.Run("wrong_level", func(t *testing.T) {
		h := start(t)
		if h.ProcessInput([]byte{1}, handshake) {
			t.Fatal("accepted data at wrong level")
		}
		err := h.Err()
		e, ok := err.(*ConnectionError)
		if !ok || e.internal != qInvalidCryptoMessageType || e.Reason != "TLS stack failed to receive data" || e.Unwrap() == nil || h.lastTLSAlert != nil {
			t.Fatalf("wrong level: %v", err)
		}
		if h.ProcessInput(nil, initial) || h.Err() != err {
			t.Fatalf("parser error lost: %v", h.Err())
		}
	})
	t.Run("wrong_message", func(t *testing.T) {
		h := start(t)
		if !h.ProcessInput([]byte{20, 0}, initial) || h.Err() != nil {
			t.Fatal(h.Err())
		}
		if h.oneRTTKeysAvailable() || h.lastTLSAlert != nil || h.parserError != nil {
			t.Fatal("partial message handled as complete")
		}
		if !h.ProcessInput([]byte{0, 0}, initial) || h.parserError != nil {
			t.Fatal("handshake failure reported as a parser error")
		}
		checkUnexpectedHandshakeMessage(t, h.Err())
	})
	t.Run("crypto_frame", func(t *testing.T) {
		h := start(t)
		s := h.session
		s.lastReceivedPacketInfo = receivedPacketInfo{decrypted: true, decryptedLevel: initial, packetNumber: 1, receiptTime: s.stats.start, now: s.stats.start}
		// PING followed by a CRYPTO frame carrying a premature Finished.
		r := newReader([]byte{byte(fPing), byte(fCrypto), 0, 4, 20, 0, 0, 0})
		header := packetHeader{form: ietfLongHeaderPacket, longPacketType: initialPacket}
		s.framer.processIETFFrameData(&r, &header, initial, &s.quicConnection)
		err := s.err
		checkUnexpectedHandshakeMessage(t, err)
		if seq := &s.cryptoStream.substreams[initialData].sequencer; seq.numBytesConsumed() != 4 || seq.numBytesBuffered() != 0 {
			t.Fatal("TLS accepted the CRYPTO input before closing", seq.numBytesConsumed(), seq.numBytesBuffered())
		}
		if e := err.(*ConnectionError); e.FrameType != fCrypto {
			t.Fatalf("TLS alert recorded frame %#x, want CRYPTO", e.FrameType)
		}
	})
}

func checkUnexpectedHandshakeMessage(t *testing.T, err error) {
	t.Helper()
	e, ok := err.(*ConnectionError)
	if !ok || e.internal != qHandshakeFailed || e.Code != 0x100+uint64(bssl.SSL_AD_UNEXPECTED_MESSAGE) || !strings.HasPrefix(e.Reason, "TLS handshake failure (ENCRYPTION_INITIAL) 10: unexpected_message. SSLErrorStack:") || e.Unwrap() == nil {
		t.Fatalf("unexpected Finished at Initial level: %v", err)
	}
}

func TestQUICInteropTicketLookupOrder(t *testing.T) {
	p := echoServer(t, "accept")
	first := p.dial(t, nil)
	first.onTestSequence(func() { first.cryptoStream.SetServerApplicationStateForResumption([]byte("encoded settings")) })
	p.echo(t, first, []byte("ticket"))
	first.Close()

	cfg := *p.c
	key := p.key
	serverID := key.ServerID
	var sslConfig qcrypto.SSLConfig
	now := uint64(time.Now().Unix())
	state := cfg.SessionCache.Lookup(serverID, now)
	if state == nil {
		t.Fatal("expected a session ticket")
	}
	// A synchronous verifier in the SSL context cannot replace the required
	// proof verifier. Configuration failure precedes ticket lookup.
	missing := cfg
	missing.ProofVerifier = nil
	missing.SessionCache = new(qcrypto.ClientSessionCache)
	missing.SessionCache.Insert(serverID, state.TLSSession, state.TransportParams, state.ApplicationState)
	tls := *cfg.TLS
	tls.CustomVerifyCallback = func(context.Context, *bssl.Conn, *byte) error { return nil }
	missing.TLS = &tls
	client, peer := net.Pipe()
	defer peer.Close()
	counted := &countedDatagramConn{Conn: client}
	if _, err := (*QuicSessionPool)(nil).newTestClientSession(counted, p.key, false, &missing, qcrypto.SSLConfig{}); err != base.ERR_QUIC_HANDSHAKE_FAILED {
		t.Fatalf("missing verifier: %v", err)
	}
	if n := counted.closes.Load(); n != 1 {
		t.Fatalf("constructor failure closed socket %d times", n)
	}
	if kept := missing.SessionCache.Lookup(serverID, now); kept == nil || kept.TLSSession != state.TLSSession {
		t.Fatal("missing verifier consumed the ticket")
	}

	// SNI is set before Lookup, so invalid SNI must leave the ticket usable.
	cfg.SessionCache = new(qcrypto.ClientSessionCache)
	key.ServerID = qcrypto.NewServerID(strings.Repeat("s", 256), uint16(p.port))
	cfg.SessionCache.Insert(key.ServerID, state.TLSSession, state.TransportParams, state.ApplicationState)
	h := testHandshakerFor(t, key, &cfg, sslConfig)
	if err := h.CryptoConnect(context.Background(), nil); err != base.ERR_QUIC_HANDSHAKE_FAILED {
		t.Fatalf("invalid SNI: %v", err)
	}
	if h.SSL == nil || h.SSL.GetSession() != nil {
		t.Fatal("unexpected session on SNI failure")
	}
	if kept := cfg.SessionCache.Lookup(key.ServerID, now); kept == nil || kept.TLSSession != state.TLSSession {
		t.Fatal("SNI failure consumed the ticket")
	}

	// Trust anchor IDs are set after SSL_set_session, which consumes the ticket.
	key.ServerID = serverID
	cfg.SessionCache.Insert(key.ServerID, state.TLSSession, state.TransportParams, state.ApplicationState)
	sslConfig.TrustAnchorIDs = []byte{3, 1}
	h = testHandshakerFor(t, key, &cfg, sslConfig)
	// Changing the caller's settings after construction cannot change this SSL.
	sslConfig.TrustAnchorIDs[0] = 1
	err := h.CryptoConnect(context.Background(), nil)
	if e, ok := err.(*ConnectionError); !ok || e.Reason != "Client failed to set TLS Trust Anchor IDs" {
		t.Fatalf("invalid anchor list: %v", err)
	}
	if h.handshakeConfig != nil || h.sslConfig.TrustAnchorIDs != nil {
		t.Fatal("handshaker retained configuration after setup")
	}
	if h.SSL.GetSession() != state.TLSSession || cfg.SessionCache.Lookup(serverID, now) != nil {
		t.Fatal("anchor validation preceded session lookup")
	}
}

func TestQUICInteropEarlyDataConsumesQueuedMessage(t *testing.T) {
	p := echoServer(t, "accept")
	first := p.dial(t, nil)
	var params1 qcrypto.NegotiatedParameters
	var zeroLimit, postLimit uint64
	first.onTestSequence(func() {
		h1 := &first.cryptoStream.TLSClientHandshaker
		params1 = h1.cryptoNegotiatedParams
		zeroLimit = h1.bufferSizeLimitForLevel(handshake)
		postLimit = h1.bufferSizeLimitForLevel(application)
	})
	if params1.CipherSuite == 0 || params1.KeyExchangeGroup == 0 || params1.PeerSignatureAlgorithm == 0 || params1.EncryptedClientHello || zeroLimit != 0 || postLimit == 0 {
		t.Fatalf("initial negotiation: %+v / %d, %d", params1, zeroLimit, postLimit)
	}
	first.onTestSequence(func() { first.cryptoStream.SetServerApplicationStateForResumption([]byte("encoded settings")) })
	p.echo(t, first, []byte("ticket"))
	first.Close()

	h := testHandshakerFor(t, p.key, p.c, qcrypto.SSLConfig{})
	err := h.CryptoConnect(context.Background(), func(_ *bssl.Config, cached *qcrypto.ResumptionState) error {
		if cached == nil || h.SSL.GetSession() != cached.TLSSession {
			t.Fatal("ticket was not installed")
		}
		// Queue a complete, unexpected Finished before the first SSL_do_handshake.
		// An early return must not strand it until another datagram arrives.
		if err := h.SSL.ProvideQUICData(bssl.EncryptionInitial, []byte{20, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
		h.AdvanceHandshake()
		return h.Err()
	})
	if h.cryptoNegotiatedParams.CipherSuite != params1.CipherSuite {
		t.Fatal("did not restore the early cipher", h.cryptoNegotiatedParams)
	}
	if !h.session.attemptedZeroRTT || string(h.earlyState) != "encoded settings" {
		t.Fatalf("early state not restored: %v", err)
	}
	checkUnexpectedHandshakeMessage(t, err)
}

type verification struct {
	canceled <-chan struct{}
	finish   func(error)
}

type delayedProofVerifier struct {
	qcrypto.ProofVerifier
	started chan<- verification
	alert   byte
}

func (v delayedProofVerifier) VerifyCertChain(ctx context.Context, host string, port uint16, chain [][]byte, ocsp, scts []byte, vc *qcrypto.ProofVerifyContext, outAlert *byte, finish func(error)) (func(), error) {
	canceled := make(chan struct{})
	verified := func(err error) {
		if err != nil {
			finish(err)
			return
		}
		v.started <- verification{canceled, func(err error) {
			vc.Runner.Call(func() {
				if v.alert != 0 {
					*outAlert = v.alert
				}
				finish(err)
			})
		}}
	}
	abort, rv := v.ProofVerifier.VerifyCertChain(ctx, host, port, chain, ocsp, scts, vc, outAlert, verified)
	if rv == nil {
		verified(nil)
	} else if rv != base.ERR_IO_PENDING {
		return nil, rv
	}
	return func() {
		if abort != nil {
			abort()
		}
		close(canceled)
	}, base.ERR_IO_PENDING
}

func TestQUICInteropAsyncVerify(t *testing.T) {
	p := echoServer(t)
	for _, mode := range []string{"async", "wait", "reject", "reject-alert", "close"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			udp, err := net.Dial("udp", "127.0.0.1:"+strconv.Itoa(p.port))
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			cfg := *p.c
			cfg.SessionCache = nil
			started := make(chan verification, 1)
			if mode != "async" {
				v := delayedProofVerifier{ProofVerifier: cfg.ProofVerifier, started: started}
				if mode == "reject-alert" {
					v.alert = bssl.SSL_AD_BAD_CERTIFICATE
				}
				cfg.ProofVerifier = v
			}
			s, err := newSession(udp, newRunningSessionPool(t), p.key, false, &cfg)
			if err != nil {
				t.Fatal(err)
			}
			initializeTestStreams(s)
			result := s.startCryptoConnect(ctx)
			defer s.Close()
			if mode != "async" {
				var verifier verification
				select {
				case verifier = <-started:
				case <-s.done:
					t.Fatal(s.Err())
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				var waiting bool
				s.pool.Runner.Call(func() {
					h := &s.cryptoStream.TLSClientHandshaker
					pending := h.proofVerifyCallback
					// A second SSL_do_handshake must keep the outstanding request.
					h.AdvanceHandshake()
					err = h.Err()
					waiting = pending != nil && h.proofVerifyCallback == pending && h.expectedSSLError == bssl.ErrWantCertificateVerify && !h.oneRTTKeysAvailable()
				})
				if err != nil || !waiting || len(started) != 0 {
					t.Fatalf("pending verification was restarted: %v", err)
				}
				if mode == "close" {
					s.Close()
					select {
					case <-verifier.canceled:
					default:
						t.Fatal("closing session did not cancel proof verification")
					}
					verifier.finish(nil)
					return
				}
				if mode == "reject" || mode == "reject-alert" {
					rejected := errors.New("asynchronous verifier rejected certificate")
					verifier.finish(rejected)
					select {
					case <-s.done:
						if !errors.Is(s.Err(), rejected) {
							t.Fatalf("certificate rejection lost: %v", s.Err())
						}
						alert := bssl.SSL_AD_CERTIFICATE_UNKNOWN
						if mode == "reject-alert" {
							alert = bssl.SSL_AD_BAD_CERTIFICATE
						}
						var e *ConnectionError
						if !errors.As(s.Err(), &e) || e.Code != 0x100+uint64(alert) {
							t.Fatalf("want TLS alert %d, got %v", alert, s.Err())
						}
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
					return
				}
				verifier.finish(nil)
			}
			select {
			case err := <-result:
				if err != nil {
					t.Fatal(err)
				}
				p.echo(t, s, []byte("asynchronous certificate verified"))
			case <-s.done:
				t.Fatal(s.Err())
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}
