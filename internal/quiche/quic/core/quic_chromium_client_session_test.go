package core

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/quic/crypto"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

func testClientConfig() *CryptoClientConfig { return testClientConfigWithVerifier(nil) }

// Transport tests have no Chromium pool to supply a verifier and group preferences.
func testClientConfigWithVerifier(v *cert.Verifier) *CryptoClientConfig {
	ctx := ssl.NewNaiveConfigService().GetSSLContextConfig()
	proof := crypto.NewProofVerifierChromium(v, map[string]struct{}{"proxy.example": {}, "another.example": {}}, nil)
	config := NewCryptoClientConfig(proof, new(qcrypto.ClientSessionCache))
	config.PreferredGroups = ctx.GetSupportedGroups(false)
	config.ClientKeyShares = ctx.GetSupportedGroups(true)
	config.ALPSUseNewCodepoint = true
	ssl.ConfigureCertificateCompression(config.TLS)
	return config
}

// Core tests use a bare transport without an HTTP/3 pool, aliases or
// delegates. The full creation path is exercised in net/quic.
func newTestClientSession(udp net.Conn, runner *chromium.SingleThreadTaskRunner, key qcrypto.ServerID, requireConfirmation bool, cfg *CryptoClientConfig, sslConfig qcrypto.SSLConfig) (session *Session, err error) {
	if udp == nil {
		return nil, net.ErrClosed
	}
	defer func() {
		if err != nil {
			_ = udp.Close()
		}
	}()
	random := NewQuicheRandom(nil)
	id, err := CreateRandomConnectionID(random)
	if err != nil {
		return nil, err
	}
	// Packet fixtures drive callbacks manually. Keep their alarms on an
	// unstarted sequence while using synchronous test operations.
	alarmRunner := runner
	if alarmRunner == nil {
		alarmRunner = testAlarmFactory().taskRunner
	}
	s, err := NewConnection(udp, id, random, alarmRunner)
	if err != nil {
		return nil, err
	}
	s.taskRunner = runner
	if runner == nil {
		s.setTestTime(s.stats.start)
	}
	config := testQuicConfig()
	config.AddConnectionOptionsToSend([]uint32{MakeQuicTag('O', 'R', 'I', 'G')})
	s.Client = &testSessionVisitor{SpdySession: NewSpdySession(s, &config)}
	s.RequireConfirmation = requireConfirmation
	s.AddPacketReader(udp)
	verifyContext := &qcrypto.ProofVerifyContext{CertVerifyFlags: cert.VerifyDisableNetworkFetches, Runner: runner}
	if err := s.CreateQuicCryptoClientStream(key, verifyContext, cfg, sslConfig); err != nil {
		return nil, err
	}
	return s, nil
}

func newSession(udp net.Conn, runner *chromium.SingleThreadTaskRunner, key qcrypto.ServerID, requireConfirmation bool, cfg *CryptoClientConfig) (*Session, error) {
	svc := ssl.NewNaiveConfigService()
	sslConfig := ssl.GetQUICSSLConfig(svc, svc.GetEchMode(key.Host), nil)
	s, err := newTestClientSession(udp, runner, key, requireConfirmation, cfg, sslConfig)
	if err != nil {
		return nil, err
	}
	if err := s.Initialize(nil); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func newTestTransport(udp net.Conn, runner *chromium.SingleThreadTaskRunner, key qcrypto.ServerID, requireConfirmation bool, cfg *CryptoClientConfig) (*Session, error) {
	s, err := newSession(udp, runner, key, requireConfirmation, cfg)
	if err != nil {
		return nil, err
	}
	initializeTestStreams(s)
	return s, nil
}

// Transport-only tests reserve the same three IDs without installing
// an HTTP/3 decoder. The echo peer sends raw unidirectional streams.
func initializeTestStreams(s *Session) {
	spdy := s.testClient().SpdySession
	spdy.initializeTestCodecs()
	spdy.MaybeInitializeHttp3UnidirectionalStreams()
	if s.numStaticStreams != 3 {
		panic("missing static stream credit")
	}
}

func testSendStreamType(stream *Stream) uint64 {
	switch sender := stream.sequencer.stream.(type) {
	case *SendControlStream:
		return ControlStream
	case *qpackSendStream:
		return sender.http3StreamType
	default:
		panic("missing static send stream")
	}
}

func testStaticStreams(s *Session) [3]*Stream {
	return testResult(s, func() [3]*Stream {
		return [3]*Stream{s.streamMap[2], s.streamMap[6], s.streamMap[10]}
	})
}

func newTestRunner(t *testing.T) *chromium.SingleThreadTaskRunner {
	runner := testutil.NewTaskRunner()
	t.Cleanup(runner.Close)
	return runner
}

func testServerID(port int) qcrypto.ServerID {
	return qcrypto.NewServerID("proxy.example", uint16(port))
}

func dialTestClient(t *testing.T, ctx context.Context, udp net.Conn, key qcrypto.ServerID, cfg *CryptoClientConfig) (*Session, error) {
	s, err := newTestTransport(udp, newTestRunner(t), key, false, cfg)
	if err != nil {
		return nil, err
	}
	s.StartReading()
	if err := <-s.startCryptoConnect(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func TestInitialRoundTripTime(t *testing.T) {
	for _, tt := range []struct {
		srtt    int64
		initial time.Duration
	}{
		{0, initialRTT}, {7, 10 * time.Millisecond}, {129000, 129 * time.Millisecond}, {3000000, time.Second},
	} {
		s := activeTestSession(t)
		if tt.srtt > 0 {
			s.config().SetInitialRoundTripTimeUSToSend(uint64(tt.srtt))
		}
		s.sentPacketManager.setFromConfig(s.config())
		b, ok := s.cryptoStream.setTransportParameters(new(bssl.Config))
		if !ok {
			t.Fatal("failed to set transport parameters")
		}
		p, err := ParseTransportParameters(IsClient, b)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.initialRoundTripTimeUS.value; got != uint64(tt.srtt) {
			t.Fatalf("initial_round_trip_time = %d, want %d", got, tt.srtt)
		}
		if got := s.sentPacketManager.rttStats.smoothedOrInitialRTT(); got != tt.initial {
			t.Fatalf("sender RTT = %s, want %s", got, tt.initial)
		}
		if got := s.sentPacketManager.probeTimeoutDelay(getPacketNumberSpace(initial)); got != 3*tt.initial {
			t.Fatalf("first PTO = %s, want %s", got, 3*tt.initial)
		}
		if got := s.GetStats().SRTTUS; got != tt.initial.Microseconds() {
			t.Fatalf("initial SRTT = %d", got)
		}
		s.sentPacketManager.rttStats.updateRTT(51*time.Millisecond, 0, time.Now())
		if got := s.GetStats(); got.SRTTUS != 51000 || got.EstimatedBandwidth == 0 {
			t.Fatalf("sampled SRTT = %d, bandwidth = %d", got.SRTTUS, got.EstimatedBandwidth)
		}
	}
}

type gatedHandshake struct {
	earlyGate
	release chan struct{}
	stop    chan struct{}
	once    sync.Once
}

func (g *gatedHandshake) Read(buf []byte) (int, error) {
	select {
	case <-g.stop:
		return 0, net.ErrClosed
	case <-g.release:
		return g.Conn.Read(buf)
	}
}

func (g *gatedHandshake) Close() error {
	g.once.Do(func() { close(g.stop) })
	return g.Conn.Close()
}

func TestGoingAwayRejectsIncomingStream(t *testing.T) {
	s := activeTestSession(t)
	s.GoingAway = true
	if incoming := s.createIncomingStream(1); incoming != nil || s.err != nil {
		t.Fatal("checked stream direction while going away", incoming, s.err)
	}

	// A GOAWAY with ID zero closes admission before the pool is notified.
	s = activeTestSession(t)
	s.testClient().OnHttp3GoAway(0)
	if incoming := s.createIncomingStream(1); incoming != nil || s.GoingAway || s.err != nil {
		t.Fatal("checked stream direction after GOAWAY", incoming, s.err)
	}
}

func TestCreateSessionAndCancelBeforeCryptoConnect(t *testing.T) {
	runner := newTestRunner(t)
	key := testServerID(443)
	for _, start := range []bool{false, true} {
		a, b := net.Pipe()
		s, err := newTestTransport(a, runner, key, true, testClientConfig())
		if err != nil {
			t.Fatal(err)
		}
		if !s.RequireConfirmation || s.reader == nil || s.reader.socket != a || s.reader.completed != nil || s.reader.readPending {
			t.Fatal("lost per-attempt snapshot or read too early")
		}
		if s.writer == nil || s.writer.delegate != s || s.writer.isWriteBlocked() || s.writer.runner != runner {
			t.Fatal("session must have its own unblocked packet writer before StartReading")
		}
		if start {
			s.StartReading()
			reader := s.reader
			s.StartReading()
			if reader == nil || s.reader != reader || !reader.readPending {
				t.Fatal("StartReading posted duplicate reads")
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := <-s.startCryptoConnect(ctx); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		returned := make(chan error, 2)
		for i := 0; i < 2; i++ {
			go func() { returned <- s.Close() }()
		}
		for i := 0; i < 2; i++ {
			select {
			case err := <-returned:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Close before CryptoConnect blocked")
			}
		}
		if s.reader != nil || s.Err() == nil || s.cryptoStream.SSL != nil || s.cryptoStream.handshakeConfig != nil {
			t.Fatal("pending session survived shutdown")
		}
		b.Close()
	}
	a, b := net.Pipe()
	defer b.Close()
	s, err := newTestClientSession(a, runner, key, false, testClientConfig(), qcrypto.SSLConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if s.writer == nil || s.writer.delegate != nil {
		t.Fatal("connection must own the writer before the session installs its delegate")
	}
	if s.visitor != nil || s.sentPacketManager.unackedPackets.packets.Capacity() != 0 || s.cryptoStream.session != s {
		t.Fatal("transport initialized before the application registered its session")
	}
	h := &s.cryptoStream.TLSClientHandshaker
	for i := range s.cryptoStream.substreams {
		if s.cryptoStream.substreams[i].sequencer.stream != &s.cryptoStream {
			t.Fatal("sequencer not bound to the client crypto stream", i)
		}
	}
	if h.SSL == nil || h.handshakeConfig == nil || connectionFromSSL(h.SSL).delegate != h || h.sessionCache == nil {
		t.Fatal("missing crypto stream or SSL before Initialize")
	}
	if h.SSL.ServerName() != "" || h.SSL.GetSession() != nil || h.handshakeConfig.PermuteExtensions {
		t.Fatal("CryptoConnect setup ran during session construction")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if h.SSL != nil || h.handshakeConfig != nil || h.sessionCache != nil || h.proofVerifier != nil {
		t.Fatal("closing a session before Initialize retained TLS state")
	}
	if s.framer != nil || s.sentPacketManager != nil || s.config() != nil {
		t.Fatal("closing a session before Initialize retained packet keys or configuration")
	}
	if _, err := newTestClientSession(nil, runner, key, false, testClientConfig(), qcrypto.SSLConfig{}); err == nil {
		t.Fatal("accepted a missing UDP connection")
	}
	if _, err := b.Read(make([]byte, 1)); err == nil {
		t.Fatal("discarded constructor did not close UDP")
	}
}

func TestSessionInitializationFailure(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	s, err := newTestClientSession(client, nil, testServerID(443), false, testClientConfig(), qcrypto.SSLConfig{})
	if err != nil {
		t.Fatal(err)
	}
	// The first application of the local config normally has no peer
	// parameters. Supply an incomplete negotiated config to fail after
	// the visitor and unacked map have been installed.
	s.config().negotiated = true
	if err := s.Initialize(nil); err == nil {
		t.Fatal("accepted missing connection IDs")
	}
	if s.visitor != s || s.sentPacketManager.unackedPackets.packets.Capacity() == 0 {
		t.Fatal("did not enter Initialize")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s.sentPacketManager != nil || s.framer != nil || s.config() != nil || s.reader != nil || s.cryptoStream.SSL != nil {
		t.Fatal("connection retained transport resources")
	}
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("datagram socket remained open")
	}
}

func TestQUICInteropCreateSessionAttempt(t *testing.T) {
	p := echoServer(t, "accept")
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	first := p.dial(t, nil)
	first.onTestSequence(func() { first.cryptoStream.SetServerApplicationStateForResumption([]byte("settings")) })
	p.echo(t, first, []byte("ticket"))
	first.Close()

	udp, err := net.Dial("udp", "127.0.0.1:"+strconv.Itoa(p.port))
	if err != nil {
		t.Fatal(err)
	}
	gate := &gatedHandshake{earlyGate: earlyGate{Conn: udp, gate: make(chan struct{})}, release: make(chan struct{}), stop: make(chan struct{})}
	s, err := newTestTransport(gate, p.runner, p.key, true, p.c)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.StartReading()
	result := s.startCryptoConnect(ctx)
	if !testResult(s, s.GetCryptoStream().ResumptionAttempted) {
		t.Fatal("missing 0-RTT state")
	}
	control := testStaticStreams(s)[0]
	if err := control.testWrite([]byte{0, 4, 0}, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-gate.gate:
	case err := <-result:
		t.Fatal("CryptoConnect before 1-RTT", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case err := <-result:
		t.Fatal("0-RTT finished a confirmation-required attempt", err)
	default:
	}
	close(gate.release)
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if !testResult(s, s.GetCryptoStream().EarlyDataAccepted) {
		t.Fatal("early data not accepted")
	}
	p.echo(t, s, []byte("request"))
}
