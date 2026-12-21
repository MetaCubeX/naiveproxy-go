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
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func testClientConfig() *CryptoClientConfig { return testClientConfigWithVerifier(nil) }

// Transport tests have no Chromium pool to supply a verifier and group preferences.
func testClientConfigWithVerifier(v *cert.Verifier) *CryptoClientConfig {
	ctx := ssl.NewClientContext(ssl.NewNaiveConfigService(), v)
	proof := ctx.NewProofVerifierChromium(map[string]struct{}{"proxy.example": {}, "another.example": {}})
	config := NewCryptoClientConfig(proof, new(qcrypto.ClientSessionCache))
	config.PreferredGroups = ctx.GetSupportedGroups(false)
	config.ClientKeyShares = ctx.GetSupportedGroups(true)
	config.ALPSUseNewCodepoint = true
	ssl.ConfigureCertificateCompression(config.TLS)
	return config
}

// Core tests use a bare transport without an HTTP/3 pool, aliases or
// delegates. The full creation path is exercised in net/quic.
func (p *QuicSessionPool) newTestClientSession(udp net.Conn, key SessionKey, requireConfirmation bool, cfg *CryptoClientConfig, sslConfig qcrypto.SSLConfig) (session *Session, err error) {
	if udp == nil {
		return nil, net.ErrClosed
	}
	defer func() {
		if err != nil {
			p.closeSocket(udp)
		}
	}()
	random, err := NewQuicheRandom(nil)
	if err != nil {
		return nil, err
	}
	id, err := CreateRandomConnectionID(random)
	if err != nil {
		return nil, err
	}
	var runner *chromium.SingleThreadTaskRunner
	if p != nil {
		runner = p.Runner
	}
	s, err := NewConnection(udp, id, random, runner)
	if err != nil {
		return nil, err
	}
	if s.alarmFactory.taskRunner == nil {
		s.alarmFactory = testAlarmFactory()
	}
	config := initializeQuicConfig()
	requireConfirmation = p.configureTestAttempt(key, &s.quicConnection, &config, requireConfirmation)
	if err := s.ConstructClientSession(p, key, udp, &config, requireConfirmation, cert.VerifyDisableNetworkFetches, cfg, sslConfig); err != nil {
		return nil, err
	}
	return s, nil
}

func (p *QuicSessionPool) configureTestAttempt(key SessionKey, conn *quicConnection, config *QuicConfig, requireConfirmation bool) bool {
	config.AddConnectionOptionsToSend([]uint32{MakeQuicTag('O', 'R', 'I', 'G')})
	if p == nil {
		return requireConfirmation
	}
	p.ConfigureInitialRTTEstimate(key, config)
	conn.SetKeepAlivePingTimeout(p.PingTimeout)
	return requireConfirmation || !p.HasQuicEverWorkedOnCurrentNetwork()
}

func newSession(udp net.Conn, pool *QuicSessionPool, key SessionKey, requireConfirmation bool, cfg *CryptoClientConfig) (*Session, error) {
	sslConfig := ssl.NewClientContext(ssl.NewNaiveConfigService(), nil).GetQUICSSLConfig(key.ServerID.Host, nil)
	s, err := pool.newTestClientSession(udp, key, requireConfirmation, cfg, sslConfig)
	if err != nil {
		return nil, err
	}
	if err := s.Initialize(nil); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (p *QuicSessionPool) newTestTransport(udp net.Conn, key SessionKey, requireConfirmation bool, cfg *CryptoClientConfig) (*Session, error) {
	s, err := newSession(udp, p, key, requireConfirmation, cfg)
	if err != nil {
		return nil, err
	}
	initializeTestStreams(s)
	return s, nil
}

// Transport-only tests reserve the same three IDs without installing
// an HTTP/3 decoder. The echo peer sends raw unidirectional streams.
func initializeTestStreams(s *Session) {
	spdy := NewSpdySession(s)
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

func newTestSessionPool() *QuicSessionPool {
	return NewQuicSessionPool(serverproperties.NewServerProperties())
}

func newRunningSessionPool(t *testing.T) *QuicSessionPool {
	pool := newTestSessionPool()
	pool.Runner = testutil.NewTaskRunner()
	t.Cleanup(pool.Runner.Close)
	return pool
}

func testProxyKey(port int) SessionKey {
	return NewSessionKey(base.HostPortPair{Host: "proxy.example", Port: uint16(port)}, base.DirectProxyChain(), base.CreateTransient(), true)
}

func testOrigin(key SessionKey) url.SchemeHostPort {
	return url.NewSchemeHostPort("https", key.ServerID.Host, key.ServerID.Port)
}

func (s *Session) ConfirmConnection(ctx context.Context) error {
	return testResult(s, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.requireConfirmation && !s.OneRTTKeysAvailable() {
			return errors.New("activation before handshake confirmation")
		}
		if s.err != nil {
			return s.err
		}
		s.pool.ActivateAndMapSessionToAliasKey(s, SessionAliasKey{SessionKey: s.sessionKey})
		return nil
	})
}

func dialTestClient(t *testing.T, ctx context.Context, udp net.Conn, key SessionKey, cfg *CryptoClientConfig) (*Session, error) {
	s, err := newRunningSessionPool(t).newTestTransport(udp, key, false, cfg)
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

func TestServerNetworkStats(t *testing.T) {
	for _, tt := range []struct {
		srtt    int64
		initial time.Duration
	}{
		{0, initialRTT}, {7, 10 * time.Millisecond}, {129000, 129 * time.Millisecond}, {3000000, time.Second},
	} {
		pool, key := newTestSessionPool(), testProxyKey(443)
		pool.httpServerProperties.SetServerNetworkStats(testOrigin(key), key.NetworkAnonymizationKey, serverproperties.ServerNetworkStats{SRTT: time.Duration(tt.srtt) * time.Microsecond})
		s := activeTestSession(t)
		s.pool, s.sessionKey = pool, key
		s.requireConfirmation = s.pool.configureTestAttempt(s.sessionKey, &s.quicConnection, s.config(), s.pool.WasQuicRecentlyBroken(s.sessionKey))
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
		s.sentPacketManager.handshakeFinished = false // 1-RTT keys installed, HANDSHAKE_DONE outstanding
		s.NotifyFactoryOfSessionGoingAway()
		if got := pool.getServerNetworkStatsSmoothedRTT(key).Microseconds(); got != tt.initial.Microseconds() {
			t.Fatalf("GOAWAY cached %d", got)
		}
		s.sentPacketManager.rttStats.updateRTT(51*time.Millisecond, 0, time.Now())
		s.closeWithError(errors.New("close"), false)
		s.tearDownLocalConnectionState()
		if got := pool.getServerNetworkStatsSmoothedRTT(key).Microseconds(); got != 51000 {
			t.Fatalf("close cached %d", got)
		}
		early := activeTestSession(t)
		early.pool, early.sessionKey = pool, key
		early.cryptoStream.state = handshakeStart
		early.closeWithError(errors.New("0-RTT connection failed"), true)
		early.tearDownLocalConnectionState()
		if got := pool.getServerNetworkStatsSmoothedRTT(key).Microseconds(); got != 0 {
			t.Fatalf("failed handshake left cached RTT %d", got)
		}
	}
}

func TestConfirmConnectionPolicy(t *testing.T) {
	ctx := context.Background()
	pool, key := newTestSessionPool(), testProxyKey(443)
	attempt := func() *Session {
		s := activeTestSession(t)
		s.pool, s.sessionKey = pool, key
		s.cryptoStream.state = handshakeStart
		s.sentPacketManager.handshakeFinished = false
		s.requireConfirmation = s.pool.configureTestAttempt(s.sessionKey, &s.quicConnection, s.config(), s.pool.WasQuicRecentlyBroken(s.sessionKey))
		return s
	}
	complete := func(s *Session) {
		s.cryptoStream.state = handshakeComplete
		s.onCryptoHandshakeComplete()
	}
	cold := attempt()
	if !cold.requireConfirmation {
		t.Fatal("fresh pool did not require confirmation")
	}
	complete(cold)
	if err := cold.ConfirmConnection(ctx); err != nil || cold.pool.ActiveSessions[cold.sessionKey] != cold {
		t.Fatal("1-RTT not activated", err)
	}
	cold.NotifyFactoryOfSessionGoingAway()
	if cold.pool.ActiveSessions[cold.sessionKey] == cold || !pool.everWorked || pool.WasQuicRecentlyBroken(key) {
		t.Fatal("wrong state after GOAWAY")
	}

	inactive := attempt()
	if inactive.requireConfirmation {
		t.Fatal("warm pool unexpectedly required confirmation")
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if err := inactive.ConfirmConnection(canceled); !errors.Is(err, context.Canceled) || inactive.pool.ActiveSessions[inactive.sessionKey] == inactive {
		t.Fatal("activated after cancellation", err)
	}
	inactive.closeWithError(net.ErrClosed, true)
	inactive.tearDownLocalConnectionState()
	if pool.WasQuicRecentlyBroken(key) || pool.getServerNetworkStatsSmoothedRTT(key).Microseconds() != 0 {
		t.Fatal("inactive failure marked recently broken or retained RTT")
	}

	active := attempt()
	if err := active.ConfirmConnection(ctx); err != nil {
		t.Fatal(err)
	}
	active.closeWithError(net.ErrClosed, true)
	active.tearDownLocalConnectionState()
	if !pool.WasQuicRecentlyBroken(key) {
		t.Fatal("active failure did not mark recently broken")
	}
	retry := attempt()
	if !retry.requireConfirmation {
		t.Fatal("recent failure not honored")
	}
	neverActive := attempt()
	neverActive.closeWithError(net.ErrClosed, true)
	neverActive.tearDownLocalConnectionState()
	if !pool.WasQuicRecentlyBroken(key) {
		t.Fatal("inactive failure cleared earlier failure")
	}
	complete(retry)
	if !pool.WasQuicRecentlyBroken(key) {
		t.Fatal("handshake completion cleared recently broken too early")
	}
	if err := retry.ConfirmConnection(ctx); err != nil || retry.pool.ActiveSessions[retry.sessionKey] != retry {
		t.Fatal("activation should not require HANDSHAKE_DONE", err)
	}
	overlapping := attempt()
	retry.closeWithError(net.ErrClosed, true)
	retry.tearDownLocalConnectionState()
	if pool.WasQuicRecentlyBroken(key) || attempt().requireConfirmation || !overlapping.requireConfirmation {
		t.Fatal("confirmation applies only to future attempts")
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

func (p *interopServer) recentlyBroken() bool {
	return p.pool.WasQuicRecentlyBroken(p.key)
}

func (p *interopServer) startGated(t *testing.T, ctx context.Context) (*Session, *gatedHandshake, <-chan error) {
	t.Helper()
	g := &gatedHandshake{earlyGate: earlyGate{gate: make(chan struct{})}, release: make(chan struct{}), stop: make(chan struct{})}
	s := p.newTransport(t, func(c net.Conn) net.Conn { g.Conn = c; return g })
	result := s.startCryptoConnect(ctx)
	if testResult(s, s.EarlyApplicationState) == nil {
		t.Fatal("missing cached state")
	}
	return s, g, result
}

func TestQUICInteropConfirmAfterInterruptedEarlyData(t *testing.T) {
	for _, mode := range []string{"complete", "cancel", "disconnect"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			p := echoServer(t, "two-tickets")
			first := p.dial(t, nil)
			if err := first.ConfirmConnection(ctx); err != nil {
				t.Fatal(err)
			}
			first.onTestSequence(func() { first.cryptoStream.SetServerApplicationStateForResumption([]byte("settings")) })
			p.echo(t, first, []byte("two tickets"))
			first.Close()

			// A session activated with the first ticket disappears before
			// any 1-RTT response reaches the client.
			old, cut, firstResult := p.startGated(t, ctx)
			if old.requireConfirmation {
				t.Fatal("warm session should activate immediately")
			}
			if err := <-firstResult; err != nil {
				t.Fatal(err)
			}
			if err := old.ConfirmConnection(ctx); err != nil {
				t.Fatal(err)
			}
			st, err := old.OpenStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.testWrite([]byte("early request"), false); err != nil {
				t.Fatal(err)
			}
			select {
			case <-cut.gate:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			cut.Close()
			select {
			case <-old.Done():
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if !p.recentlyBroken() {
				t.Fatal("early disconnect was not recorded")
			}

			// The second ticket still permits 0-RTT SETTINGS. Application
			// requests must wait until the new TLS handshake completes.
			s, gate, result := p.startGated(t, ctx)
			if !s.requireConfirmation {
				t.Fatal("second ticket did not require confirmation")
			}
			control := testStaticStreams(s)[0]

			if err := control.testWrite([]byte{0, 4, 0}, false); err != nil {
				t.Fatal(err)
			}
			select {
			case <-gate.gate:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			select {
			case err := <-result:
				t.Fatalf("returned before peer response: %v", err)
			default:
			}
			var want error
			switch mode {
			case "complete":
				close(gate.release)
			case "cancel":
				cancel()
				want = context.Canceled
			case "disconnect":
				gate.Close()
				want = net.ErrClosed
			}
			select {
			case err := <-result:
				if !errors.Is(err, want) {
					t.Fatalf("confirmation: %v, want %v", err, want)
				}
			case <-time.After(4 * time.Second):
				s.onTestSequence(func() {
					t.Errorf("hung confirmation: next packet %d, received %v, PTOs %d, err %v",
						s.packetCreator.nextSendingPacketNumber(), s.framer.largestDecryptedPacketNumbers, s.stats.ptoCount, s.err)
				})
				t.FailNow()
			}
			if mode != "complete" {
				s.Close()
				if s.pool.ActiveSessions[s.sessionKey] == s || !p.recentlyBroken() {
					t.Fatal("failed activation cleared previous failure")
				}
				return
			}
			if err := s.ConfirmConnection(ctx); err != nil {
				t.Fatal(err)
			}
			if !testResult(s, s.EarlyDataAccepted) || !p.recentlyBroken() {
				t.Fatal("expected accepted 0-RTT and deferred service confirmation")
			}
			s.onTestSequence(func() { s.cryptoStream.SetServerApplicationStateForResumption([]byte("settings")) })
			p.echo(t, s, []byte("confirmed request"))
			s.onTestSequence(s.NotifyFactoryOfSessionGoingAway)
			if p.recentlyBroken() {
				t.Fatal("GOAWAY did not confirm recovered session")
			}
			next, last, lastResult := p.startGated(t, ctx)
			if next.requireConfirmation {
				t.Fatal("subsequent session still waiting for 1-RTT")
			}
			if err := <-lastResult; err != nil {
				t.Fatal(err)
			}
			if err := next.ConfirmConnection(ctx); err != nil {
				t.Fatal(err)
			}
			close(last.release)
			p.echo(t, next, []byte("resumed"))
		})
	}
}

func TestPoolGoingAwayKeepsStreamRequests(t *testing.T) {
	pool, key := newTestSessionPool(), testProxyKey(443)
	s := activeTestSession(t)
	s.pool, s.sessionKey = pool, key
	pool.httpServerProperties.SetServerNetworkStats(testOrigin(key), key.NetworkAnonymizationKey, serverproperties.ServerNetworkStats{SRTT: time.Duration(17000) * time.Microsecond})
	pool.MarkAllActiveSessionsGoingAway()
	if pool.getServerNetworkStatsSmoothedRTT(key).Microseconds() != 17000 {
		t.Fatalf("inactive alias changed pool RTT to %d", pool.getServerNetworkStatsSmoothedRTT(key).Microseconds())
	}
	if err := s.ConfirmConnection(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.sentPacketManager.rttStats.updateRTT(38*time.Millisecond, 0, s.stats.start)
	req := newTestStreamRequest()
	if err := s.TryCreateStream(req); err != base.ERR_IO_PENDING || s.NumPendingStreamRequests() != 1 {
		t.Fatal("request not queued", err)
	}
	pool.MarkAllActiveSessionsGoingAway()
	if pool.getServerNetworkStatsSmoothedRTT(key).Microseconds() != 38000 || s.pool.ActiveSessions[s.sessionKey] == s || s.goingAway || s.NumPendingStreamRequests() != 1 {
		t.Fatal("clock rotation cancelled pending work or kept the alias")
	}
	s.sentPacketManager.rttStats.updateRTT(80*time.Millisecond, 0, s.stats.start.Add(time.Second))
	pool.MarkAllActiveSessionsGoingAway()
	if pool.getServerNetworkStatsSmoothedRTT(key).Microseconds() != 38000 {
		t.Fatal("rotated the same alias twice")
	}
	s.ietfStreamIDManager.bidirectional.outgoingMaxStreams = 1
	s.onCanCreateNewOutgoingStream(false)
	select {
	case <-req.done:
		if req.err != nil || req.stream == nil {
			t.Fatal("request after rotation", req.err)
		}
	default:
		t.Fatal("queued request did not receive credit")
	}
	next := newTestStreamRequest()
	if err := s.TryCreateStream(next); err != base.ERR_IO_PENDING || s.NumPendingStreamRequests() != 1 {
		t.Fatal("second request not queued", err)
	}
	s.NotifyFactoryOfSessionGoingAway()
	s.ietfStreamIDManager.bidirectional.outgoingMaxStreams++
	s.onCanCreateNewOutgoingStream(false)
	if err := s.TryCreateStream(newTestStreamRequest()); err != base.ERR_CONNECTION_CLOSED || !s.goingAway {
		t.Fatal("new stream opened after GOAWAY", err)
	}
	if incoming := s.createIncomingStream(1); incoming != nil || s.err != nil {
		t.Fatal("checked stream direction after GOAWAY", incoming, s.err)
	}
	select {
	case <-next.done:
		t.Fatal("GOAWAY completed an existing stream request", next.err)
	default:
	}
	s.closeWithError(net.ErrClosed, true)
	s.tearDownLocalConnectionState()
	select {
	case <-next.done:
		if next.err != base.ERR_CONNECTION_CLOSED {
			t.Fatal("connection close did not cancel queued request", next.err)
		}
	default:
		t.Fatal("connection close left request pending")
	}
}

func TestPoolPingTimeoutAfterBlackhole(t *testing.T) {
	for _, tc := range []struct {
		name             string
		code             QuicErrorCode
		complete, active bool
		reduced, want    time.Duration
	}{
		{"defaults", qTooManyRTOS, true, false, reducedPingTimeout, pingTimeout},
		{"retransmissions", qTooManyRTOS, true, false, 4 * time.Second, 4 * time.Second},
		{"active-idle", qNetworkIdleTimeout, true, true, 3 * time.Second, 3 * time.Second},
		{"inactive-idle", qNetworkIdleTimeout, true, false, 3 * time.Second, pingTimeout},
		{"unconfirmed", qTooManyRTOS, false, true, 3 * time.Second, pingTimeout},
		{"longer", qTooManyRTOS, true, true, time.Minute, pingTimeout},
		{"other-close", qPacketWriteError, true, true, time.Second, pingTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, key := newTestSessionPool(), testProxyKey(443)
			session := func() *Session {
				s := activeTestSession(t)
				s.pool, s.sessionKey = pool, key
				s.requireConfirmation = s.pool.configureTestAttempt(s.sessionKey, &s.quicConnection, s.config(), s.pool.WasQuicRecentlyBroken(s.sessionKey))
				return s
			}
			s := session()
			if pool.PingTimeout != pingTimeout || pool.reducedPingTimeout != reducedPingTimeout {
				t.Fatal("wrong default PING interval")
			}
			pool.reducedPingTimeout = tc.reduced
			s.cryptoStream.state = handshakeStart
			if tc.complete {
				s.cryptoStream.state = handshakeComplete
			}
			s.sentPacketManager.handshakeFinished = false
			s.pendingStreamMap.Insert(3, newPendingStream(3, s))
			if tc.active {
				s.createStream(0)
			}
			inFlight := session()
			s.closeWithError(newConnectionCloseFrame(tc.code, 0, "test", 0), true)
			s.tearDownLocalConnectionState()
			if pool.PingTimeout != tc.want || inFlight.pingManager.keepAliveTimeout != pingTimeout {
				t.Fatalf("pool %s, existing %s", pool.PingTimeout, inFlight.pingManager.keepAliveTimeout)
			}
			next := session()
			next.createStream(0)
			next.setPingAlarm(next.stats.start)
			if got := next.pingManager.alarm.deadline().Sub(next.stats.start); got != tc.want {
				t.Fatalf("new ping interval %s, want %s", got, tc.want)
			}
		})
	}
}

func TestSessionPoolSharesNetworkStateAcrossKeys(t *testing.T) {
	p := newTestSessionPool()
	a, b := testProxyKey(443), testProxyKey(443)
	attempt := func(p *QuicSessionPool, key SessionKey) *Session {
		s := activeTestSession(t)
		s.pool, s.sessionKey = p, key
		s.requireConfirmation = s.pool.configureTestAttempt(s.sessionKey, &s.quicConnection, s.config(), s.pool.WasQuicRecentlyBroken(s.sessionKey))
		return s
	}
	first, pending := attempt(p, a), attempt(p, b)
	if !first.requireConfirmation || !pending.requireConfirmation {
		t.Fatal("new pool allowed early activation")
	}
	first.onCryptoHandshakeComplete()
	if !pending.requireConfirmation || attempt(p, b).requireConfirmation {
		t.Fatal("handshake completion must affect future attempts only")
	}
	if !attempt(newTestSessionPool(), a).requireConfirmation {
		t.Fatal("unrelated pool's network state changed")
	}
	first.sentPacketManager.rttStats.updateRTT(37*time.Millisecond, 0, first.stats.start)
	p.reducedPingTimeout = 4 * time.Second
	first.closeConnection(qTooManyRTOS, "blackhole", silentClose)
	first.tearDownLocalConnectionState()
	statsA := p.httpServerProperties.GetServerNetworkStats(testOrigin(a), a.NetworkAnonymizationKey)
	statsB := p.httpServerProperties.GetServerNetworkStats(testOrigin(b), b.NetworkAnonymizationKey)
	if statsA == nil || statsA.SRTT != 37*time.Millisecond || statsA.BandwidthEstimate == 0 || statsB != nil {
		t.Fatal("RTT or bandwidth estimate crossed anonymization keys")
	}
	next := attempt(p, b)
	if next.pingManager.keepAliveTimeout != 4*time.Second || pending.pingManager.keepAliveTimeout != pingTimeout {
		t.Fatal("PING change not confined to subsequent connections")
	}
	if err := next.ConfirmConnection(context.Background()); err != nil {
		t.Fatal(err)
	}
	next.cryptoStream.state = handshakeStart
	next.closeWithError(net.ErrClosed, true)
	next.tearDownLocalConnectionState()
	if !p.WasQuicRecentlyBroken(b) || p.WasQuicRecentlyBroken(a) || !attempt(p, b).requireConfirmation || attempt(p, a).requireConfirmation {
		t.Fatal("recently broken service crossed anonymization keys")
	}
	p.SetHasQuicEverWorkedOnCurrentNetwork(false)
	if !attempt(p, a).requireConfirmation {
		t.Fatal("new network did not require confirmation")
	}
	p.SetHasQuicEverWorkedOnCurrentNetwork(true)
	if attempt(p, a).requireConfirmation || !attempt(p, b).requireConfirmation {
		t.Fatal("job completion reset per-key failure state")
	}
}

func TestCreateSessionAndCancelBeforeCryptoConnect(t *testing.T) {
	p := newRunningSessionPool(t)
	p.SetHasQuicEverWorkedOnCurrentNetwork(true)
	key := testProxyKey(443)
	service := base.HostPortPair{Host: key.ServerID.Host, Port: key.ServerID.Port}
	p.httpServerProperties.MarkAlternativeServiceRecentlyBroken(service, key.NetworkAnonymizationKey)
	snapshot := p.WasQuicRecentlyBroken(key)
	p.httpServerProperties.ConfirmAlternativeService(service, key.NetworkAnonymizationKey)
	for _, start := range []bool{false, true} {
		a, b := net.Pipe()
		s, err := p.newTestTransport(a, key, snapshot, testClientConfig())
		if err != nil {
			t.Fatal(err)
		}
		if !s.requireConfirmation || s.reader == nil || s.reader.socket != a || s.reader.completed != nil || s.reader.readPending {
			t.Fatal("lost per-attempt snapshot or read too early")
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
	s, err := p.newTestClientSession(a, key, false, testClientConfig(), qcrypto.SSLConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if s.visitor != nil || s.sentPacketManager.unackedPackets.packets.Capacity() != 0 || s.cryptoStream.session != s {
		t.Fatal("transport initialized before the application registered its session")
	}
	h := &s.cryptoStream.TLSClientHandshaker
	if s.cryptoStream.parser != h || h.SSL == nil || h.handshakeConfig == nil || connectionFromSSL(h.SSL).delegate != h || h.sessionCache == nil {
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
	if _, err := p.newTestClientSession(nil, key, false, testClientConfig(), qcrypto.SSLConfig{}); err == nil {
		t.Fatal("accepted a missing UDP connection")
	}
	if _, err := b.Read(make([]byte, 1)); err == nil {
		t.Fatal("discarded constructor did not close UDP")
	}
}

func TestSessionInitializationFailure(t *testing.T) {
	pool := newTestSessionPool()
	client, peer := net.Pipe()
	defer peer.Close()
	s, err := pool.newTestClientSession(client, testProxyKey(443), false, testClientConfig(), qcrypto.SSLConfig{})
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
	if s.sentPacketManager.unackedPackets.packets.Capacity() != 0 || s.reader != nil || s.cryptoStream.SSL != nil {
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
	if err := first.ConfirmConnection(ctx); err != nil {
		t.Fatal(err)
	}
	first.onTestSequence(func() { first.cryptoStream.SetServerApplicationStateForResumption([]byte("settings")) })
	p.echo(t, first, []byte("ticket"))
	first.Close()

	udp, err := net.Dial("udp", "127.0.0.1:"+strconv.Itoa(p.port))
	if err != nil {
		t.Fatal(err)
	}
	gate := &gatedHandshake{earlyGate: earlyGate{Conn: udp, gate: make(chan struct{})}, release: make(chan struct{}), stop: make(chan struct{})}
	s, err := p.pool.newTestTransport(gate, p.key, true, p.c)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.StartReading()
	result := s.startCryptoConnect(ctx)
	if testResult(s, s.EarlyApplicationState) == nil {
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
	if !testResult(s, func() bool { return s.pool.ActiveSessions[s.sessionKey] != s && s.EarlyDataAccepted() }) {
		t.Fatal("wrong activation or early data state")
	}
	if err := s.ConfirmConnection(ctx); err != nil {
		t.Fatal(err)
	}
	p.echo(t, s, []byte("request"))
}
