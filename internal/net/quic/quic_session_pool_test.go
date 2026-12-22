package quic

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func testSessionPool(t *testing.T) *SessionPool {
	t.Helper()
	params := NewParams()
	params.AdditionalProxyPacketLength = 0
	p := NewSessionPool(testutil.NewTaskRunner(), ssl.NewNaiveConfigService(), nil, nil, serverproperties.NewServerProperties(), params)
	t.Cleanup(p.Runner.Close)
	t.Cleanup(p.Close)
	return p
}

func testSessionAliasKey(port uint16) SessionAliasKey {
	server := base.HostPortPair{Host: "proxy.example", Port: port}
	chain := base.ProxyChainForIPProtection([]base.ProxyServer{base.NewProxyServer(base.SchemeQUIC, server)})
	return SessionAliasKey{
		SessionKey:  NewSessionKey(server, chain.Prefix(0), base.CreateTransient(), true),
		Destination: url.NewSchemeHostPort("https", server.Host, server.Port),
	}
}

// A connected datagram socket is enough to test registration, aliasing
// and shutdown independently of TLS. Peer tests run the full handshake.
func registerSession(t *testing.T, p *SessionPool, key SessionAliasKey) *Session {
	t.Helper()
	client, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close() })
	// A previous request can have notified its caller while its job still
	// owns a crypto handle. Construct the replacement on the same sequence.
	var s *Session
	var err error
	p.Runner.Call(func() {
		s, err = p.createSessionHelper(key, cert.VerifyDisableNetworkFetches, false, socket.ServiceEndpoint{}, client)
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func activateTestSession(t *testing.T, p *SessionPool, key SessionAliasKey) *Session {
	t.Helper()
	s := registerSession(t, p, key)
	var err error
	p.Runner.Call(func() { err = p.activateSession(key, s) })
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func acquire(ctx context.Context, p *SessionPool, key SessionAliasKey, onQueued func()) (*Session, error) {
	request := NewSessionRequest(p)
	k := key.SessionKey
	err := request.requestAndWait(ctx, key.Destination, k.ProxyChain, k.NetworkAnonymizationKey, url.NewGURL(key.Destination.Serialize()), onQueued)
	if err != nil {
		return nil, err
	}
	var session *Session
	p.Runner.Call(func() {
		if handle := request.ReleaseSessionHandle(); handle != nil {
			session = handle.session
			handle.Close()
		}
	})
	if session == nil {
		return nil, base.ERR_CONNECTION_CLOSED
	}
	return session, nil
}

func TestQUICClockSkewDetector(t *testing.T) {
	ticks := time.Now()
	wall := ticks.Round(0)
	d := quicClockSkewDetector{ticks, wall}
	for _, test := range []struct {
		offset time.Duration
		want   bool
	}{
		{0, false}, {time.Second - time.Microsecond, false}, {time.Second, true},
		{-5 * time.Second, false}, {2 * time.Second, true}, {0, false},
	} {
		ticks = ticks.Add(3 * time.Second)
		wall = wall.Add(3*time.Second + test.offset)
		if got := d.clockSkewDetected(ticks, wall); got != test.want {
			t.Fatalf("offset %s: got %t, want %t", test.offset, got, test.want)
		}
	}
}

func TestQUICSessionKeyIncludesProxyAndChain(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(8443)
	session := activateTestSession(t, pool, key)
	k := key.SessionKey
	pool.Runner.Call(func() {
		if pool.findExistingSession(k) != session {
			t.Error("missing QUIC session")
		}
		if pool.hasActiveSession(NewSessionKey(base.HostPortPair{Host: "proxy.example", Port: 8443}, base.DirectProxyChain(), k.NetworkAnonymizationKey, true)) {
			t.Error("QUIC session reused across proxy chains")
		}
		if pool.hasActiveSession(NewSessionKey(base.HostPortPair{Host: "other.test", Port: 8443}, k.ProxyChain, k.NetworkAnonymizationKey, true)) {
			t.Error("QUIC session reused across hosts")
		}
	})

}

func TestSessionConstructionFailure(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(443)
	pool.Runner.Call(func() {
		if _, err := pool.createSessionHelper(key, cert.VerifyDisableNetworkFetches, false, socket.ServiceEndpoint{}, nil); err == nil {
			t.Error("accepted a missing datagram socket")
		}
		if len(pool.allSessions) != 0 || len(pool.activeSessions) != 0 || len(pool.activeCryptoConfigMap) != 0 {
			t.Error("failed constructor retained a session or configuration handle")
		}
	})
	// The failed attempt must leave a new construction for the same key usable.
	s := registerSession(t, pool, key)
	pool.Runner.Call(func() {
		if s.SendControlStream == nil || s.QpackEncoderSendStream == nil || s.QpackDecoderSendStream == nil || s.MaxInboundHeaderListSize != quicMaxHeaderListSize {
			t.Error("session returned before initializing HTTP/3")
		}
	})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if len(pool.allSessions) != 0 || len(pool.activeCryptoConfigMap) != 0 {
		t.Fatal("closed session retained a configuration handle")
	}
}

func TestQUICClosedBeforeActivation(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(8443)
	session := registerSession(t, pool, key)
	pool.Runner.Call(func() {
		if pool.hasActiveSession(key.SessionKey) || len(pool.allSessions) != 1 {
			t.Error("unconfirmed session must be registered without an alias")
		}
		session.OnHttp3GoAway(0)
		if err := pool.activateSession(key, session); err != base.ERR_CONNECTION_CLOSED {
			t.Error(err)
		}
	})
	_ = session.Close()
	if len(pool.activeSessions) != 0 || len(pool.allSessions) != 0 || len(pool.activeCryptoConfigMap) != 0 {
		t.Fatal("failed handoff retained a session or configuration")
	}
}

func TestCloseAllSessionsKeepsPool(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(443)
	retired := activateTestSession(t, pool, key)
	retired.call(func() { retired.OnHttp3GoAway(4) })
	active := activateTestSession(t, pool, key)
	owner := active.cryptoConfigHandle.owner
	pool.closeAllSessionsAndWait(base.ERR_CONNECTION_CLOSED, core.QUICConnectionCancelled)
	if active.err != base.ERR_CONNECTION_CLOSED || retired.err != base.ERR_CONNECTION_CLOSED {
		t.Fatalf("active %v, retired %v", active.err, retired.err)
	}
	if len(pool.allSessions) != 0 || len(pool.activeSessions) != 0 || len(pool.activeCryptoConfigMap) != 0 {
		t.Fatal("retained a session or an active configuration")
	}
	if next := activateTestSession(t, pool, key); next.cryptoConfigHandle.owner != owner {
		t.Fatal("closing sessions discarded the pool's cached configuration")
	}
	pool.Close()
	if pool.recentCryptoConfigMap.Size() != 0 {
		t.Fatal("pool destruction retained cached configurations")
	}
}

func TestSessionPoolCancellation(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(443)
	active := activateTestSession(t, pool, key)
	unconfirmed := registerSession(t, pool, testSessionAliasKey(8443))
	pool.Close()
	for _, s := range []*Session{active, unconfirmed} {
		var closeFrame *core.ConnectionError
		if s.err != base.ERR_ABORTED || !errors.As(s.SpdySession.Err(), &closeFrame) || closeFrame.Application || closeFrame.Code != 0 ||
			closeFrame.InternalCode() != 70 || closeFrame.Reason != "net error" || closeFrame.FrameType != 0 {
			t.Fatalf("pool shutdown: net error %v, transport %+v", s.err, s.SpdySession.Err())
		}
	}
}

// Hold posted close tasks while the real transport and network sequence
// keep running. The session releases its HTTP/3 state on a later turn.
func deferCloseNotification(p *SessionPool, s *Session) func() {
	queue := new(manualRunner)
	p.Runner.Call(func() {
		s.runner = queue
		s.RequestClose(core.QUICConnectionCancelled, "close transport")
	})
	<-s.Done()
	return func() {
		p.Runner.Call(func() {
			s.runner = p.Runner
			for _, task := range queue.tasks {
				task()
			}
			queue.tasks = nil
		})
	}
}

// A late OnConnectionClosed must not unmap a replacement session.
func TestQUICSessionClosedBeforePoolNotification(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(443)
	old := activateTestSession(t, pool, key)
	pool.clientSocketFactory = socket.Network{
		Resolve: func(context.Context) (socket.ServiceEndpoint, error) {
			return socket.ServiceEndpoint{}, base.ERR_NAME_NOT_RESOLVED
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	resume := deferCloseNotification(pool, old)
	defer resume()
	if _, err := acquire(ctx, pool, key, nil); err != base.ERR_NAME_NOT_RESOLVED {
		t.Fatalf("request did not start a new job after transport close: %v", err)
	}
	current := activateTestSession(t, pool, key)
	resume()
	pool.Runner.Call(func() {
		if old.sessionPool != nil || len(pool.allSessions) != 1 {
			t.Error("delayed notification left the old session registered")
		}
	})
	if s, err := acquire(ctx, pool, key, nil); err != nil || s != current {
		t.Fatalf("late close removed the replacement: %v", err)
	}
}

// Use a real pending header callback so close ordering covers the handle
// and its stream, including detachment before the posted notification.
func onStreamClose(t *testing.T, s *Session, want error, done func()) {
	t.Helper()
	var err error
	s.call(func() {
		st := newTestClientStream(s)
		_, err = st.ReadInitialHeaders(new(common.HttpHeaderBlock), func(_ int, err error) {
			if !errors.Is(err, want) {
				t.Errorf("read headers on close: %v, want %v", err, want)
			}
			done()
		})
	})
	if err != base.ERR_IO_PENDING {
		t.Fatal(err)
	}
}

func TestQUICSessionUnmapsBeforeCloseCallbacks(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(443)
	s := activateTestSession(t, pool, key)
	called := false
	onStreamClose(t, s, base.ERR_QUIC_PROTOCOL_ERROR, func() {
		called = true
		if pool.activeSessions[key.SessionKey] == s {
			t.Error("alias still active in close callback")
		}
		if _, ok := pool.allSessions[s]; !ok {
			t.Error("session destroyed before close callback")
		}
	})
	s.call(func() { s.RequestClose(core.QUICConnectionCancelled, "close transport") })
	<-s.Done()
	s.call(func() {
		if !called || s.sessionPool != nil {
			t.Error("missing stream close callback or pool notification")
		}
	})
}

func TestSessionUnmapAfterReplacement(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		pool := testSessionPool(t)
		key := testSessionAliasKey(443)
		old := activateTestSession(t, pool, key)
		var attached *SessionHandle
		old.call(func() {
			attached = old.createHandle()
			old.OnHttp3GoAway(4)
			if pool.hasActiveSession(key.SessionKey) || !attached.IsConnected() {
				t.Error("GOAWAY must only unmap the alias")
			}
			if late := old.createHandle(); late.IsConnected() || late.session != nil {
				t.Error("GOAWAY accepted a new session handle")
			}
		})
		if err := attached.requestStreamAndWait(context.Background(), nil); err != base.ERR_CONNECTION_CLOSED {
			t.Fatalf("attached handle started a new request after GOAWAY: %v", err)
		}
		current := activateTestSession(t, pool, key)
		if !shutdown {
			_ = old.Close()
			got, err := acquire(context.Background(), pool, key, nil)
			if err != nil || got != current {
				t.Fatalf("replacement lost: %v", err)
			}
		}
		pool.Close()
		if old.IsConnected() || current.IsConnected() || len(pool.allSessions) != 0 || len(pool.activeSessions) != 0 {
			t.Fatal("session survived shutdown")
		}
	}
}

func TestNetworkSessionKeysAndClockSkew(t *testing.T) {
	pool := testSessionPool(t)
	a, b := testSessionAliasKey(443), testSessionAliasKey(443)
	oldA := activateTestSession(t, pool, a)
	oldB := activateTestSession(t, pool, b)
	handleA, handleB := oldA.cryptoConfigHandle, oldB.cryptoConfigHandle
	if handleA.getConfig() == handleB.getConfig() {
		t.Fatal("configurations crossed network keys")
	}
	var pending SessionRequest
	var other *SessionHandle
	pool.Runner.Call(func() {
		pending.session = oldA.createHandle()
		other = oldB.createHandle()
		pool.clockSkewDetector.lastWallTime = pool.clockSkewDetector.lastWallTime.Add(-2 * time.Second)
		pool.clientSocketFactory = socket.Network{
			Resolve: func(context.Context) (socket.ServiceEndpoint, error) {
				return socket.ServiceEndpoint{}, base.ERR_NAME_NOT_RESOLVED
			},
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := acquire(ctx, pool, a, nil); err != base.ERR_NAME_NOT_RESOLVED {
		t.Fatalf("no new attempt after clock skew: %v", err)
	}
	pool.Runner.Call(func() {
		attached := pending.ReleaseSessionHandle()
		if attached == nil || attached.session != oldA || !other.IsConnected() || len(pool.activeSessions) != 0 || len(pool.allSessions) != 2 {
			t.Error("clock skew detached a live handle or left an active alias")
		}
	})
	current := activateTestSession(t, pool, a)
	pool.Runner.Call(func() {
		if current.cryptoConfigHandle.getConfig() != handleA.getConfig() || handleA.owner.numRefs != 2 || handleB.owner.numRefs != 1 || len(pool.activeCryptoConfigMap) != 2 || !pool.recentCryptoConfigMap.Empty() {
			t.Error("incorrect configuration lifetime after clock skew")
		}
	})
	_ = oldB.Close()
	pool.Runner.Call(func() {
		if len(pool.activeCryptoConfigMap) != 1 || pool.recentCryptoConfigMap.Size() != 1 || handleB.owner.numRefs != 0 {
			t.Error("connection did not release its configuration on close")
		}
	})
	_ = oldA.Close()
	pool.Runner.Call(func() {
		if handleA.owner.numRefs != 1 || pool.findExistingSession(a.SessionKey) != current {
			t.Error("old session released its replacement")
		}
	})
	pool.Close()
	if current.IsConnected() || len(pool.allSessions) != 0 || len(pool.activeCryptoConfigMap) != 0 || !pool.recentCryptoConfigMap.Empty() {
		t.Fatal("shutdown left sessions or crypto configurations")
	}
	if _, err := acquire(ctx, pool, a, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestQUICRequestHandleBeforeNotification(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(8443)
	var job *directJob
	requests := []*SessionRequest{NewSessionRequest(pool), NewSessionRequest(pool), NewSessionRequest(pool)}
	first, second, removed := requests[0], requests[1], requests[2]
	results := make([]chan error, len(requests))
	pool.Runner.Call(func() {
		job = newDirectJob(pool, key, pool.createCryptoConfigHandle(newQuicCryptoClientConfigKey(key.SessionKey)), cert.VerifyDisableNetworkFetches)
		pool.activeJobs[key.SessionKey] = job
		for i, r := range requests {
			r.sessionKey = key.SessionKey
			result := make(chan error, 1)
			results[i] = result
			r.callback = func(err error) {
				if pool.activeJobs[key.SessionKey] != nil || job.cryptoConfigHandle.owner.numRefs != 2 {
					t.Error("completion must remove the active job but retain its configuration during callbacks")
				}
				result <- err
			}
			job.addRequest(r)
		}
		removed.Close()
	})
	firstResult, removedResult := results[0], results[2]
	session := registerSession(t, pool, key)
	owner := session.cryptoConfigHandle.owner
	pool.Runner.Call(func() {
		if job.cryptoConfigHandle.owner != owner || owner.numRefs != 2 || pool.hasActiveSession(key.SessionKey) {
			t.Error("job and unconfirmed session must own independent handles")
		}
		if err := pool.activateSession(key, session); err != nil {
			t.Error(err)
		}
		pool.onJobComplete(job, nil)
	})
	if err := <-results[1]; err != nil {
		t.Fatal(err)
	}
	if err := <-firstResult; err != nil {
		t.Fatal(err)
	}
	if job.cryptoConfigHandle.owner != nil || owner.numRefs != 1 {
		t.Fatal("job did not release its handle")
	}
	if !removed.wasRemovedFromJob || removed.session != nil || removed.callback != nil || len(removedResult) != 0 {
		t.Fatal("cancelled request received a handle")
	}
	if first.session == nil || second.session == nil || first.session.session != session || first.session == second.session || second.session.session != session || first.pool != nil || second.pool != nil {
		t.Fatal("completion did not publish both handles")
	}
	if first.callback != nil || second.callback != nil {
		t.Fatal("retained completed callback")
	}
	var handle *SessionHandle
	session.call(func() {
		session.OnHttp3GoAway(4)
		if pool.hasActiveSession(key.SessionKey) {
			t.Error("GOAWAY did not remove session aliases")
		}
		handle = first.ReleaseSessionHandle()
	})
	if session.CanOpenStream() {
		t.Fatal("GOAWAY did not remove stream eligibility")
	}
	if handle == nil || handle.session != session || first.session != nil {
		t.Fatal("live handle not transferred")
	}
	if err := handle.requestStreamAndWait(context.Background(), nil); err != base.ERR_CONNECTION_CLOSED {
		t.Fatal("GOAWAY allowed a new stream", err)
	}
	session.call(func() {
		detached := second.session
		second.Close()
		if second.session != nil || detached.IsConnected() || !handle.IsConnected() || len(pool.allSessions) != 1 {
			t.Error("releasing handles disposed a going-away session")
		}
	})
	_ = session.Close()
	if len(pool.allSessions) != 0 || session.cryptoConfigHandle.owner != nil || owner.numRefs != 0 || pool.recentCryptoConfigMap.Size() != 1 {
		t.Fatal("closed session retained its configuration")
	}
}

func TestSessionHandlesClosedBeforePostedCallbacks(t *testing.T) {
	pool := testSessionPool(t)
	session := activateTestSession(t, pool, testSessionAliasKey(443))
	var handle *SessionHandle
	var pending SessionRequest
	session.call(func() {
		handle = session.createHandle()
		pending.session = session.createHandle()
	})
	called := false
	onStreamClose(t, session, net.ErrClosed, func() {
		called = true
		if handle.IsConnected() || handle.session != nil || pending.ReleaseSessionHandle() != nil || pending.session.session != nil {
			t.Error("close task observed a live session handle")
		}
	})
	session.call(func() {
		session.closeSessionOnError(net.ErrClosed, core.QUICConnectionCancelled)
		if session.Decoder != nil || session.Encoder != nil || session.sessionPool != nil {
			t.Error("pool removed the session without destroying it")
		}
		if handle.IsConnected() || pending.session.IsConnected() || len(pool.allSessions) != 0 || len(pool.activeSessions) != 0 {
			t.Error("CloseSessionOnError returned with a registered session or handle")
		}
	})
	<-session.Done()
	session.call(func() {
		if !called {
			t.Error("close task did not run")
		}
	})
}

func TestQUICDetachedHandle(t *testing.T) {
	pool := testSessionPool(t)
	session := registerSession(t, pool, testSessionAliasKey(443))
	r := &SessionRequest{}
	session.call(func() { r.session = session.createHandle() })
	_ = session.Close()
	if r.ReleaseSessionHandle() != nil || r.session == nil {
		t.Fatal("released detached handle")
	}
	r.Close()
	if r.session != nil {
		t.Fatal("detached handle not released")
	}
}

// Once the completion has run, a caller that wakes up with both signals
// ready must see its result. No completed callback remains on the request.
func TestQUICSessionCompletionBeforeCancellation(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(443)
	pool.clientSocketFactory = socket.Network{
		Resolve: func(context.Context) (socket.ServiceEndpoint, error) {
			return socket.ServiceEndpoint{}, base.ERR_NAME_NOT_RESOLVED
		},
	}
	for i := 0; i < 16; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		request := NewSessionRequest(pool)
		k := key.SessionKey
		err := request.requestAndWait(ctx, key.Destination, k.ProxyChain, k.NetworkAnonymizationKey, url.NewGURL(key.Destination.Serialize()), func() {
			// Observe the published job on its sequence before canceling.
			var job *directJob
			pool.Runner.Call(func() { job = pool.activeJobs[k] })
			if job != nil {
				<-job.done
			}
			cancel()
		})
		cancel()
		if err != base.ERR_NAME_NOT_RESOLVED {
			t.Fatalf("lost completed result: %v", err)
		}
		if request.pool != nil || request.callback != nil || request.session != nil {
			t.Fatal("completed request retained its callback")
		}
	}
}

func TestQUICRequestRetryCancelsSibling(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(443)
	pool.clientSocketFactory = socket.Network{
		Resolve: func(context.Context) (socket.ServiceEndpoint, error) {
			return socket.ServiceEndpoint{}, base.ERR_NAME_NOT_RESOLVED
		},
	}
	start := func(r *SessionRequest, done func(error)) {
		k := key.SessionKey
		rv := r.Request(context.Background(), key.Destination, k.ProxyChain, k.NetworkAnonymizationKey, cert.VerifyDisableNetworkFetches, url.NewGURL(key.Destination.Serialize()), done)
		if rv != base.ERR_IO_PENDING {
			t.Errorf("Request: %v", rv)
		}
	}
	requests := []*SessionRequest{NewSessionRequest(pool), NewSessionRequest(pool)}
	retry := make(chan error, 1)
	calls := 0
	pool.Runner.Call(func() {
		for i, request := range requests {
			sibling := requests[1-i]
			start(request, func(rv error) {
				calls++
				if rv != base.ERR_NAME_NOT_RESOLVED || calls != 1 {
					t.Errorf("original callback %d: %v", calls, rv)
					return
				}
				// Either waiter can run first. The new job has the same key
				// but must never detach a waiter from the completed job.
				start(NewSessionRequest(pool), func(rv error) { retry <- rv })
				sibling.Close()
			})
		}
	})
	select {
	case rv := <-retry:
		if rv != base.ERR_NAME_NOT_RESOLVED || calls != 1 {
			t.Fatalf("retry returned %v after %d callbacks", rv, calls)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("retry did not complete")
	}
}

func TestDirectJobStartResult(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(8443)
	u := url.NewGURL(key.Destination.Serialize())
	k := key.SessionKey
	var resolved atomic.Int32
	pool.clientSocketFactory = socket.Network{
		Resolve: func(context.Context) (socket.ServiceEndpoint, error) {
			resolved.Add(1)
			return socket.ServiceEndpoint{}, base.ERR_NAME_NOT_RESOLVED
		},
	}
	for _, pending := range []bool{false, true} {
		destination := url.SchemeHostPort{}
		want := 0
		if pending {
			destination = key.Destination
			want = 1
		}
		queued := 0
		request := NewSessionRequest(pool)
		rv := request.requestAndWait(context.Background(), destination, k.ProxyChain, k.NetworkAnonymizationKey, u, func() { queued++ })
		if rv != base.ERR_NAME_NOT_RESOLVED || queued != want || int(resolved.Load()) != want || request.wasAddedToJob != pending {
			t.Errorf("pending=%v: result=%v, queued=%d, resolutions=%d, added=%v", pending, rv, queued, resolved.Load(), request.wasAddedToJob)
		}
		pool.Runner.Call(func() {
			if request.callback != nil || request.pool != nil || len(pool.activeJobs) != 0 || len(pool.activeCryptoConfigMap) != 0 {
				t.Error("completed request retained an active job, callback or configuration")
			}
		})
	}
}

func TestDirectJobRequiresFinalHostResult(t *testing.T) {
	for _, resolve := range []bool{true, false} {
		pool := testSessionPool(t)
		pool.clientSocketFactory = socket.Network{
			Resolve: func(context.Context) (socket.ServiceEndpoint, error) {
				if resolve {
					return socket.ServiceEndpoint{}, base.ERR_IO_PENDING
				}
				return socket.ServiceEndpoint{AddrPort: proxyEndpoint}, nil
			},
			Dial: func(context.Context, string, netip.AddrPort) (net.Conn, error) {
				return nil, base.ERR_IO_PENDING
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, err := acquire(ctx, pool, testSessionAliasKey(443), nil)
		cancel()
		if err != base.ERR_UNEXPECTED {
			t.Fatalf("resolve=%t: %v", resolve, err)
		}
	}
}

func TestQUICJobCompletion(t *testing.T) {
	for _, mode := range []string{"success", "failure", "cancel-first", "cancel-last", "pool-close", "no-waiters", "shutdown"} {
		t.Run(mode, func(t *testing.T) {
			type traceKey struct{}
			deadline, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			ctx, cancel := context.WithCancel(context.WithValue(deadline, traceKey{}, 1))
			defer cancel()
			started, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			pool := testSessionPool(t)
			key := testSessionAliasKey(8443)
			pool.clientSocketFactory = socket.Network{
				Resolve: func(jobCtx context.Context) (socket.ServiceEndpoint, error) {
					if calls.Add(1) != 1 {
						return socket.ServiceEndpoint{}, errors.New("duplicate DNS request")
					}
					if _, ok := jobCtx.Deadline(); ok || jobCtx.Value(traceKey{}) != 1 {
						t.Error("lost values or inherited the caller deadline")
					}
					close(started)
					select {
					case <-jobCtx.Done():
						return socket.ServiceEndpoint{}, jobCtx.Err()
					case <-release:
					}
					if mode == "failure" {
						return socket.ServiceEndpoint{}, base.ERR_QUIC_PROTOCOL_ERROR
					}
					return socket.ServiceEndpoint{AddrPort: proxyEndpoint}, nil
				},
			}
			type result struct {
				s   *Session
				err error
			}
			async := func(c context.Context, queued func()) <-chan result {
				done := make(chan result, 1)
				go func() { s, err := acquire(c, pool, key, queued); done <- result{s, err} }()
				return done
			}
			one := async(ctx, nil)
			select {
			case <-started:
			case <-deadline.Done():
				t.Fatal(deadline.Err())
			}
			var job *directJob
			pool.Runner.Call(func() { job = pool.activeJobs[key.SessionKey] })
			if job == nil || job.key != key {
				t.Fatal("wrong QUIC destination or key")
			}
			if mode == "cancel-last" || mode == "no-waiters" || mode == "shutdown" {
				cancel()
				if a := <-one; !errors.Is(a.err, context.Canceled) || a.s != nil {
					t.Fatalf("cancel: %+v", a)
				}
				var alive bool
				pool.Runner.Call(func() {
					alive = pool.activeJobs[key.SessionKey] == job && len(job.requests) == 0 && len(pool.activeSessions) == 0
				})
				if !alive {
					t.Fatal("CancelRequest stopped the shared connection attempt")
				}
			}
			if mode == "shutdown" {
				pool.Close()
				select {
				case <-job.done:
					if len(pool.activeJobs) != 0 || len(pool.activeSessions) != 0 {
						t.Fatal("job or session survived shutdown")
					}
				default:
					t.Fatal("shutdown did not wait for the resolver")
				}
				return
			}
			var two <-chan result
			if mode != "no-waiters" {
				joined := make(chan struct{})
				two = async(deadline, func() { close(joined) })
				select {
				case <-joined:
				case <-deadline.Done():
					t.Fatal("second request never joined")
				}
			}
			if mode == "cancel-first" {
				cancel()
				if a := <-one; !errors.Is(a.err, context.Canceled) || a.s != nil {
					t.Fatalf("first: %+v", a)
				}
			}
			var active *Session
			if mode == "pool-close" {
				pool.Close()
			} else if mode != "failure" {
				// An alias that appeared during resolution completes the same job
				// without opening a second datagram socket.
				active = activateTestSession(t, pool, key)
			}
			close(release)
			select {
			case <-job.done:
			case <-deadline.Done():
				t.Fatal(deadline.Err())
			}
			if calls.Load() != 1 {
				t.Fatalf("got %d attempts", calls.Load())
			}
			if mode == "failure" || mode == "pool-close" {
				var want error = base.ERR_QUIC_PROTOCOL_ERROR
				if mode == "pool-close" {
					want = net.ErrClosed
				}
				a, b := <-one, <-two
				if !errors.Is(a.err, want) || !errors.Is(b.err, want) || a.s != nil || b.s != nil {
					t.Fatalf("results %+v and %+v, want %v", a, b, want)
				}
				if len(pool.activeCryptoConfigMap) != 0 || (mode == "failure" && pool.recentCryptoConfigMap.Size() != 1) || (mode == "pool-close" && !pool.recentCryptoConfigMap.Empty()) {
					t.Fatal("failed job leaked or lost its crypto handle")
				}
				return
			}
			if mode == "no-waiters" {
				s, err := acquire(deadline, pool, key, nil)
				if err != nil || s != active {
					t.Fatalf("could not reuse unclaimed connection: %v", err)
				}
			} else if b := <-two; b.err != nil || b.s != active {
				t.Fatalf("second request: %+v", b)
			}
			if mode == "success" {
				if a := <-one; a.err != nil || a.s != active {
					t.Fatalf("first request: %+v", a)
				}
			}
			pool.Runner.Call(func() {
				if len(pool.allSessions) != 1 || active.cryptoConfigHandle.owner.numRefs != 1 {
					t.Error("session must retain the only remaining crypto handle")
				}
			})
			pool.Close()
			if active.IsConnected() {
				t.Fatal("lost QUIC connection")
			}
		})
	}
}

// The interop harness waits outside the client's network sequence.
func (r *SessionRequest) requestAndWait(ctx context.Context, destination url.SchemeHostPort, chain base.ProxyChain, key base.NetworkAnonymizationKey, u url.GURL, onQueued func()) error {
	pool := r.pool
	done := make(chan error, 1)
	var rv error
	pool.Runner.Call(func() {
		rv = r.Request(ctx, destination, chain, key, cert.VerifyDisableNetworkFetches, u, func(err error) { done <- err })
	})
	if rv != base.ERR_IO_PENDING {
		return rv
	}
	if onQueued != nil {
		onQueued()
	}
	select {
	case rv = <-done:
	case <-ctx.Done():
		pool.Runner.Call(func() {
			if r.pool != nil {
				r.Close()
				done <- ctx.Err()
			}
		})
		rv = <-done
	}
	return rv
}

func TestSessionHandleLifetime(t *testing.T) {
	p := testSessionPool(t)
	s := registerSession(t, p, testSessionAliasKey(443))
	p.Runner.Call(func() {
		active, released := s.createHandle(), s.createHandle()
		s.RemoveHandle(released)
		if len(s.handles) != 1 {
			t.Error("session retained a released handle")
		}
		s.notifyFactoryOfSessionGoingAway()
		late := s.createHandle()
		if late.IsConnected() || !active.IsConnected() {
			t.Error("going away must reject only new handles")
		}
		s.CloseAllHandles()
		s.CloseAllHandles()
		if active.IsConnected() || !released.IsConnected() || late.IsConnected() || len(s.handles) != 0 {
			t.Error("only registered handles should be disconnected")
		}
		released.Close()
	})
}

func TestPathValidationDialerReturnsCurrentSocket(t *testing.T) {
	p := testSessionPool(t)
	current, peer := net.Pipe()
	defer current.Close()
	defer peer.Close()
	target := netip.MustParseAddrPort("127.0.0.1:3128")
	p.clientSocketFactory = socket.Network{
		Dial: func(_ context.Context, network string, endpoint netip.AddrPort) (net.Conn, error) {
			if network != "udp" || endpoint != target {
				t.Fatalf("unexpected probe destination %s %s", network, endpoint)
			}
			return current, nil
		},
	}
	if conn, rv := p.configureSocket(context.Background(), target, current); conn != nil || rv != base.ERR_UNEXPECTED {
		t.Fatal("probe reused the current socket", conn, rv)
	}
	if err := current.SetDeadline(time.Time{}); err != nil {
		t.Fatal("rejected probe closed the current socket", err)
	}
}
