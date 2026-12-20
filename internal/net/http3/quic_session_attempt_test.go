package http3

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
)

var proxyEndpoint = netip.MustParseAddrPort("127.0.0.1:443")

func testSessionAttempt(t *testing.T, endpoint netip.AddrPort, dial socket.DialEndpoint) *sessionAttempt {
	t.Helper()
	pool := testSessionPool(t)
	pool.network.Dial = dial
	key := testSessionAliasKey(endpoint.Port())
	handle := pool.createCryptoConfigHandle(newQuicCryptoClientConfigKey(key.SessionKey))
	t.Cleanup(func() { pool.mu.Lock(); handle.release(); pool.mu.Unlock() })
	return newSessionAttempt(newDirectJob(pool, key, handle), socket.ServiceEndpoint{AddrPort: endpoint})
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
	a := testSessionAttempt(t, proxyEndpoint, func(c context.Context, network string, endpoint netip.AddrPort) (net.Conn, error) {
		calls++
		if c != ctx || network != "udp" || endpoint != proxyEndpoint {
			t.Fatalf("got %v %q", c, network)
		}
		return nil, refused
	})
	if err := a.start(ctx); err != refused || calls != 1 {
		t.Fatal(err, calls)
	}
	checkAttemptClosed(t, a, nil)
	cancel()
	a = testSessionAttempt(t, proxyEndpoint, a.delegate.pool.network.Dial)
	if err := a.start(ctx); err != context.Canceled || calls != 1 {
		t.Fatal(err, calls)
	}
	checkAttemptClosed(t, a, nil)
}

func TestSessionAttemptErrorWithSocket(t *testing.T) {
	udp, remote := net.Pipe()
	defer remote.Close()
	refused := errors.New("UDP connect failed after socket creation")
	a := testSessionAttempt(t, proxyEndpoint, func(context.Context, string, netip.AddrPort) (net.Conn, error) { return udp, refused })
	if err := a.start(context.Background()); err != refused {
		t.Fatal(err)
	}
	checkAttemptClosed(t, a, remote)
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
	if err := a.start(ctx); err != context.Canceled {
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
	go func() { result <- a.start(ctx) }()
	_ = remote.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := remote.Read(make([]byte, 2048)); err != nil || n < 1200 {
		t.Fatalf("initial flight: %d %v", n, err)
	}
	pool := a.delegate.pool
	pool.mu.Lock()
	registered := len(pool.allSessions) == 1 && len(pool.activeSessions) == 0 && a.delegate.cryptoConfigHandle.owner.numRefs == 2
	pool.mu.Unlock()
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
	if a.delegate.pool.WasQuicRecentlyBroken(a.delegate.key.SessionKey) {
		t.Fatal("marked unactivated attempt broken")
	}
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
			if err := a.doCreateSession(ctx); err != nil {
				t.Fatal(err)
			}
			if test.startReader {
				if err := a.doCreateSessionComplete(nil); err != nil {
					t.Fatal(err)
				}
			}
			if err := a.session.conn.CloseWithQuicError(core.QUICProofInvalid, "invalid proof"); err != nil {
				t.Fatal(err)
			}
			if err := a.doLoop(ctx, nil); err != test.want {
				t.Fatal(err)
			}
			checkAttemptClosed(t, a, remote)
		})
	}
}

func TestSessionAttemptCancelBeforeActivation(t *testing.T) {
	p := startPeer(t, "accept")
	ctx, cancel := context.WithTimeout(p.ctx, 6*time.Second)
	defer cancel()

	a := testSessionAttempt(t, netip.AddrPortFrom(proxyEndpoint.Addr(), uint16(p.port)), func(ctx context.Context, _ string, _ netip.AddrPort) (net.Conn, error) {
		return p.openSocket(ctx, nil)
	})
	a.delegate.cryptoConfigHandle.owner.config = p.client
	if err := a.doCreateSession(ctx); err != nil || a.nextState != attemptCreateSessionComplete {
		t.Fatal(err, a.nextState)
	}
	session := a.session
	defer session.Close()
	if err := a.doCreateSessionComplete(nil); err != nil || a.nextState != attemptCryptoConnect {
		t.Fatal(err, a.nextState)
	}
	if err := a.doCryptoConnect(ctx, nil); err != nil || a.nextState != attemptConfirmConnection {
		t.Fatal(err, a.nextState)
	}
	cancel()
	if err := a.doLoop(ctx, nil); err != context.Canceled {
		t.Fatal(err)
	}
	checkAttemptClosed(t, a, nil)
	select {
	case <-session.Done():
	default:
		t.Fatal("attempt returned before HTTP/3 cleanup")
	}
}
