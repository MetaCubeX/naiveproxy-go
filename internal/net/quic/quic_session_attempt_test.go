package quic

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
)

var proxyEndpoint = netip.MustParseAddrPort("127.0.0.1:443")

func testSessionAttempt(t *testing.T, endpoint netip.AddrPort, dial socket.DialEndpoint) *sessionAttempt {
	t.Helper()
	pool := testSessionPool(t)
	pool.clientSocketFactory = socket.Network{Dial: dial}
	key := testSessionAliasKey(endpoint.Port())
	var attempt *sessionAttempt
	pool.Runner.Call(func() {
		handle := pool.createCryptoConfigHandle(newQuicCryptoClientConfigKey(key.SessionKey))
		attempt = newSessionAttempt(newDirectJob(pool, key, handle, cert.VerifyDisableNetworkFetches), socket.ServiceEndpoint{AddrPort: endpoint}, cert.VerifyDisableNetworkFetches)
	})
	t.Cleanup(func() { pool.Runner.Call(attempt.delegate.cryptoConfigHandle.release) })
	return attempt
}

func checkAttemptClosed(t *testing.T, a *sessionAttempt, remote net.Conn) {
	t.Helper()
	if a.nextState != attemptNone || a.inLoop || a.session != nil {
		t.Fatalf("attempt leaked state=%v inLoop=%t session=%p", a.nextState, a.inLoop, a.session)
	}
	if remote == nil {
		return
	}
	_ = remote.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := remote.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("retained UDP transport: %d %v", n, err)
	}
}

func TestSessionAttemptCreationFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	refused := errors.New("datagram dial refused")
	calls := 0
	dial := func(c context.Context, network string, endpoint netip.AddrPort) (net.Conn, error) {
		calls++
		if c != ctx || network != "udp" || endpoint != proxyEndpoint {
			t.Fatalf("got %v %q", c, network)
		}
		return nil, refused
	}
	a := testSessionAttempt(t, proxyEndpoint, dial)
	if err := a.run(ctx); err != refused || calls != 1 {
		t.Fatal(err, calls)
	}
	checkAttemptClosed(t, a, nil)
	cancel()
	a = testSessionAttempt(t, proxyEndpoint, dial)
	if err := a.run(ctx); err != context.Canceled || calls != 1 {
		t.Fatal(err, calls)
	}
	checkAttemptClosed(t, a, nil)
}

func TestSessionAttemptErrorWithSocket(t *testing.T) {
	udp, remote := net.Pipe()
	defer remote.Close()
	refused := errors.New("UDP connect failed after socket creation")
	a := testSessionAttempt(t, proxyEndpoint, func(context.Context, string, netip.AddrPort) (net.Conn, error) { return udp, refused })
	if err := a.run(context.Background()); err != refused {
		t.Fatal(err)
	}
	checkAttemptClosed(t, a, remote)
}

func TestSessionAttemptStrictECHBeforeCryptoConnect(t *testing.T) {
	udp, remote := net.Pipe()
	defer remote.Close()
	a := testSessionAttempt(t, proxyEndpoint, func(context.Context, string, netip.AddrPort) (net.Conn, error) { return udp, nil })
	a.delegate.pool.sslConfigService = ssl.NewNaiveConfigServiceWithECHMode(base.EchStrict)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := a.run(ctx); err != base.ERR_STRICT_ECH_REQUIRED {
		t.Fatal(err)
	}
	// No ClientHello may reach an endpoint with missing ECH metadata.
	checkAttemptClosed(t, a, remote)
}

func TestSessionAttemptInvalidECHConfig(t *testing.T) {
	udp, remote := net.Pipe()
	defer remote.Close()
	a := testSessionAttempt(t, proxyEndpoint, func(context.Context, string, netip.AddrPort) (net.Conn, error) { return udp, nil })
	a.endpoint.ECHConfigList = []byte{0}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := a.createSession(ctx); err != nil {
		t.Fatal(err)
	}
	session := a.session
	var rv, cause error
	session.call(func() {
		rv = a.doLoop(nil)
		cause = session.SpdySession.Err()
	})
	if rv != base.ERR_QUIC_HANDSHAKE_FAILED {
		t.Fatalf("session attempt error = %v", rv)
	}
	var detail *core.ConnectionError
	if !errors.As(cause, &detail) || detail.Reason != "Client failed to set ECHConfigList" {
		t.Fatalf("lost connection error: %v", cause)
	}
	checkAttemptClosed(t, a, nil)
}

func TestSessionAttemptCancelDuringDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	udp, remote := net.Pipe()
	defer remote.Close()
	a := testSessionAttempt(t, proxyEndpoint, func(context.Context, string, netip.AddrPort) (net.Conn, error) {
		cancel()
		return udp, nil
	})
	if err := a.run(ctx); err != context.Canceled {
		t.Fatal(err)
	}
	checkAttemptClosed(t, a, remote)
}

func TestSessionAttemptCancelDuringCryptoConnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	udp, remote := net.Pipe()
	defer remote.Close()

	a := testSessionAttempt(t, proxyEndpoint, func(context.Context, string, netip.AddrPort) (net.Conn, error) { return udp, nil })
	result := make(chan error, 1)
	go func() { result <- a.run(ctx) }()
	_ = remote.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := remote.Read(make([]byte, 2048)); err != nil || n < 1200 {
		t.Fatalf("initial flight: %d %v", n, err)
	}
	pool := a.delegate.pool
	var registered bool
	pool.Runner.Call(func() {
		registered = len(pool.allSessions) == 1 && len(pool.activeSessions) == 0 && a.delegate.cryptoConfigHandle.owner.numRefs == 2
	})
	if !registered {
		t.Fatal("handshake started before registering the session and its configuration")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handshake ignored cancellation")
	}
	checkAttemptClosed(t, a, remote)
	pool.Runner.Call(func() {
		if pool.wasQuicRecentlyBroken(a.delegate.key.SessionKey) {
			t.Error("marked unactivated attempt broken")
		}
	})
}

func TestSessionAttemptCloseBeforeCryptoConnect(t *testing.T) {
	for _, test := range []struct {
		name        string
		startReader bool
		want        error
	}{
		{"before_reading", false, base.ERR_CONNECTION_CLOSED},
		{"proof_invalid", true, base.ERR_QUIC_HANDSHAKE_FAILED},
	} {
		t.Run(test.name, func(t *testing.T) {
			udp, remote := net.Pipe()
			defer remote.Close()
			ctx := context.Background()

			a := testSessionAttempt(t, proxyEndpoint, func(context.Context, string, netip.AddrPort) (net.Conn, error) { return udp, nil })
			if err := a.createSession(ctx); err != nil {
				t.Fatal(err)
			}
			var err error
			if test.startReader {
				a.session.call(func() { err = a.doCreateSessionComplete(nil) })
				if err != nil {
					t.Fatal(err)
				}
			}
			a.session.call(func() { a.session.RequestClose(core.QUICProofInvalid, "invalid proof") })
			<-a.session.Done()
			a.delegate.pool.Runner.Call(func() { err = a.doLoop(nil) })
			if err != test.want {
				t.Fatal(err)
			}
			checkAttemptClosed(t, a, remote)
		})
	}
}

func TestSessionAttemptActiveSessionBeforeConfirmation(t *testing.T) {
	a := testSessionAttempt(t, proxyEndpoint, nil)
	pool, key := a.delegate.pool, a.delegate.key
	candidate := registerSession(t, pool, key)
	existing := activateTestSession(t, pool, key)
	var rv error
	pool.Runner.Call(func() {
		a.ctx, a.nextState, a.session = context.Background(), attemptConfirmConnection, candidate
		rv = a.doLoop(nil)
	})
	if rv != nil || a.session != existing || a.nextState != attemptNone {
		t.Fatalf("confirmation result %v, reused %v, state %d", rv, a.session == existing, a.nextState)
	}
	select {
	case <-candidate.Done():
	case <-time.After(time.Second):
		t.Fatal("duplicate session still registered")
	}
	pool.Runner.Call(func() {
		if pool.findExistingSession(key.SessionKey) != existing || len(pool.allSessions) != 1 || !existing.IsConnected() {
			t.Error("retiring the duplicate removed the active session")
		}
		var frame *core.ConnectionError
		if !errors.As(candidate.SpdySession.Err(), &frame) || frame.InternalCode() != core.QUICConnectionCancelled {
			t.Errorf("duplicate session closed with %v", candidate.SpdySession.Err())
		}
	})
}

func TestSessionAttemptCancelBeforeActivation(t *testing.T) {
	p := startPeer(t, "accept")
	ctx, cancel := context.WithTimeout(p.ctx, 6*time.Second)
	defer cancel()

	a := testSessionAttempt(t, netip.AddrPortFrom(proxyEndpoint.Addr(), uint16(p.port)), func(ctx context.Context, _ string, _ netip.AddrPort) (net.Conn, error) {
		return p.openSocket(ctx, nil)
	})
	a.delegate.cryptoConfigHandle.owner.config = p.client
	if err := a.createSession(ctx); err != nil || a.nextState != attemptCreateSessionComplete {
		t.Fatal(err, a.nextState)
	}
	session := a.session
	defer session.Close()
	var err error
	session.call(func() { err = a.doCreateSessionComplete(nil) })
	if err != nil || a.nextState != attemptCryptoConnect {
		t.Fatal(err, a.nextState)
	}
	session.StartReading()
	if err := session.cryptoConnectAndWait(ctx); err != nil {
		t.Fatal(err, a.nextState)
	}
	cancel()
	session.call(func() {
		a.nextState = attemptConfirmConnection
		err = a.doLoop(nil)
	})
	if err != context.Canceled {
		t.Fatal(err)
	}
	checkAttemptClosed(t, a, nil)
	select {
	case <-session.Done():
	case <-time.After(time.Second):
		t.Fatal("attempt did not finish HTTP/3 cleanup")
	}
}

// Drive the actual sequence while a test waits outside its callbacks.
func (a *sessionAttempt) run(ctx context.Context) error {
	done := make(chan error, 1)
	a.delegate.pool.Runner.PostTask(func() {
		if rv := a.start(ctx, func(rv error) { done <- rv }); rv != base.ERR_IO_PENDING {
			done <- rv
		}
	})
	return <-done
}

// Stop between creation and StartReading to exercise the close paths.
func (a *sessionAttempt) createSession(ctx context.Context) error {
	done := make(chan error, 1)
	a.delegate.pool.Runner.PostTask(func() {
		a.ctx = ctx
		a.nextState = attemptCreateSessionComplete
		a.delegate.pool.createSessionAsync(ctx, func(session *Session, rv error) {
			a.session = session
			done <- rv
		}, a.delegate.key, a.certVerifyFlags, a.wasAlternativeServiceRecentlyBroken, a.endpoint)
	})
	return <-done
}

func (s *Session) cryptoConnectAndWait(ctx context.Context) error {
	done := make(chan error, 1)
	s.runner.PostTask(func() {
		if rv := s.CryptoConnect(ctx, func(rv error) { done <- rv }); rv != base.ERR_IO_PENDING {
			done <- rv
		}
	})
	return <-done
}

// A gated socket holds all server packets. Only cached state can make
// an attempt active until the test releases the server's handshake.
type gatedHandshake struct {
	net.Conn
	release, stop chan struct{}
	once          sync.Once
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

func (p *peer) startGatedAttempt(t *testing.T, ctx context.Context, pool *SessionPool, key SessionAliasKey) (*Session, *gatedHandshake, <-chan error) {
	t.Helper()
	gate := &gatedHandshake{release: make(chan struct{}), stop: make(chan struct{})}
	var a *sessionAttempt
	pool.Runner.Call(func() {
		pool.clientSocketFactory = socket.Network{
			Dial: func(ctx context.Context, _ string, _ netip.AddrPort) (net.Conn, error) {
				return p.openSocket(ctx, func(c net.Conn) net.Conn { gate.Conn = c; return gate })
			},
		}
		handle := pool.createCryptoConfigHandle(newQuicCryptoClientConfigKey(key.SessionKey))
		a = newSessionAttempt(newDirectJob(pool, key, handle, cert.VerifyDisableNetworkFetches), socket.ServiceEndpoint{AddrPort: netip.AddrPortFrom(proxyEndpoint.Addr(), uint16(p.port))}, cert.VerifyDisableNetworkFetches)
	})
	t.Cleanup(func() { pool.Runner.Call(a.delegate.cryptoConfigHandle.release) })
	if err := a.createSession(ctx); err != nil {
		t.Fatal(err)
	}
	s := a.session
	t.Cleanup(func() { _ = s.Close() })
	result := make(chan error, 1)
	s.call(func() {
		a.callback = func(rv error) { result <- rv }
		if rv := a.doLoop(nil); rv != base.ERR_IO_PENDING {
			result <- rv
		}
		// The peer advertises extended CONNECT, even when its QPACK
		// capacity is zero. The gate still holds this connection's SETTINGS.
		if !s.GetCryptoStream().ResumptionAttempted() || !s.AllowExtendedConnect || s.SettingsReceived {
			t.Error("0-RTT did not restore the peer's extended CONNECT setting")
		}
	})
	return s, gate, result
}

func TestQUICInteropConfirmAfterInterruptedEarlyData(t *testing.T) {
	for _, mode := range []string{"complete", "cancel", "disconnect"} {
		t.Run(mode, func(t *testing.T) {
			p := startPeer(t, "two-tickets")
			ctx, cancel := context.WithTimeout(p.ctx, 8*time.Second)
			defer cancel()
			first := p.dial(t)
			pool, key := first.sessionPool, first.sessionAliasKey
			roundTrip := func(s *Session) {
				t.Helper()
				st, err := p.connect(s, 0)
				if err != nil {
					t.Fatal(err)
				}
				if err := echo(st, []byte("ticket")); err != nil {
					t.Fatal(err)
				}
			}
			roundTrip(first)
			first.call(func() {
				if !first.RequireConfirmation || !first.OneRTTKeysAvailable() || !pool.hasActiveSession(key.SessionKey) {
					t.Error("cold connection activated before confirmation")
				}
				first.notifyFactoryOfSessionGoingAway()
				if pool.hasActiveSession(key.SessionKey) || !pool.hasQuicEverWorkedOnCurrentNetwork() || pool.getServerNetworkStatsSmoothedRTT(key.SessionKey) <= 0 {
					t.Error("GOAWAY retained the alias or lost the network state")
				}
			})
			_ = first.Close()
			broken := func() (result bool) {
				pool.Runner.Call(func() { result = pool.wasQuicRecentlyBroken(key.SessionKey) })
				return
			}
			// Lose the warm connection before receiving any 1-RTT packets.
			old, cut, ready := p.startGatedAttempt(t, ctx, pool, key)
			select {
			case err := <-ready:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			old.call(func() {
				if old.RequireConfirmation || old.OneRTTKeysAvailable() || pool.findExistingSession(key.SessionKey) != old {
					t.Error("first ticket did not activate the warm connection")
				}
				if initial, cached := old.GetStats().SRTTUS, pool.getServerNetworkStatsSmoothedRTT(key.SessionKey); cached <= 0 || initial <= 0 {
					t.Errorf("missing cached RTT: %d us, %s", initial, cached)
				}
			})
			_ = cut.Close()
			select {
			case <-old.Done():
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if !broken() {
				t.Fatal("active disconnect was not recorded")
			}

			// With the second ticket the client can still send SETTINGS in
			// 0-RTT, but the session cannot be handed out until 1-RTT.
			s, gate, result := p.startGatedAttempt(t, ctx, pool, key)
			s.call(func() {
				if !s.RequireConfirmation || pool.hasActiveSession(key.SessionKey) || pool.getServerNetworkStatsSmoothedRTT(key.SessionKey) != 0 {
					t.Error("retry ignored the failed handshake")
				}
			})
			select {
			case err := <-result:
				t.Fatalf("confirmation returned before 1-RTT: %v", err)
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
				_ = gate.Close()
				want = net.ErrClosed
			}
			select {
			case err := <-result:
				if !errors.Is(err, want) {
					t.Fatalf("confirmation: %v, want %v", err, want)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("confirmation did not complete")
			}
			if !broken() {
				t.Fatal("attempt cleared the earlier failure before the session drained")
			}
			if mode != "complete" {
				pool.Runner.Call(func() {
					if pool.hasActiveSession(key.SessionKey) {
						t.Error("failed attempt retained an active alias")
					}
				})
				return
			}
			s.call(func() {
				if !s.OneRTTKeysAvailable() || !s.GetCryptoStream().EarlyDataAccepted() || pool.findExistingSession(key.SessionKey) != s {
					t.Error("recovered connection not active with accepted early data")
				}
			})
			roundTrip(s)
			s.call(s.notifyFactoryOfSessionGoingAway)
			if broken() {
				t.Fatal("GOAWAY did not confirm recovery")
			}
			next, last, lastResult := p.startGatedAttempt(t, ctx, pool, key)
			select {
			case err := <-lastResult:
				if err != nil || next.RequireConfirmation {
					t.Fatal("recovered service required confirmation", err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			close(last.release)
			roundTrip(next)
		})
	}
}
