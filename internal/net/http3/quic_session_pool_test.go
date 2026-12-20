package http3

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func testSessionPool(t *testing.T) *SessionPool {
	t.Helper()
	p := NewSessionPool(testutil.NewTaskRunner(), socket.Network{}, ssl.NewClientContext(ssl.NewNaiveConfigService(), nil), serverproperties.NewServerProperties(), nil)
	t.Cleanup(p.Runner.Close)
	t.Cleanup(p.Close)
	return p
}

func testSessionAliasKey(port uint16) quic.SessionAliasKey {
	server := base.HostPortPair{Host: "proxy.example", Port: port}
	chain := base.ProxyChainForIPProtection([]base.ProxyServer{base.NewProxyServer(base.SchemeQUIC, server)})
	return quic.SessionAliasKey{
		SessionKey:  quic.NewSessionKey(server, chain.Prefix(0), base.CreateTransient()),
		Destination: url.CheckedHTTPSOrigin(server.Host, server.Port),
	}
}

// A connected datagram socket is enough to test registration, aliasing
// and shutdown independently of TLS. Peer tests run the full handshake.
func registerSession(t *testing.T, p *SessionPool, key quic.SessionAliasKey) *Session {
	t.Helper()
	client, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close() })
	s, err := p.createSessionHelper(key, false, client, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func activateTestSession(t *testing.T, p *SessionPool, key quic.SessionAliasKey) *Session {
	t.Helper()
	s := registerSession(t, p, key)
	if err := p.activateSession(key, s); err != nil {
		t.Fatal(err)
	}
	return s
}

func acquire(ctx context.Context, p *SessionPool, key quic.SessionAliasKey, onQueued func()) (*Session, error) {
	request := NewSessionRequest(p)
	k := key.SessionKey
	err := request.requestAndWait(ctx, key.Destination, k.ProxyChain, k.NetworkAnonymizationKey, url.NewGURL(key.Destination.Serialize()), onQueued)
	if err != nil {
		return nil, err
	}
	handle := request.ReleaseSessionHandle()
	if handle == nil {
		return nil, base.ERR_CONNECTION_CLOSED
	}
	return handle.session, nil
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
	if pool.findExistingSession(k) != session {
		t.Fatal("missing QUIC session")
	}
	if pool.hasActiveSession(quic.NewSessionKey(base.HostPortPair{Host: "proxy.example", Port: 8443}, base.DirectProxyChain(), k.NetworkAnonymizationKey)) {
		t.Fatal("QUIC session reused across proxy chains")
	}
	if pool.hasActiveSession(quic.NewSessionKey(base.HostPortPair{Host: "other.test", Port: 8443}, k.ProxyChain, k.NetworkAnonymizationKey)) {
		t.Fatal("QUIC session reused across hosts")
	}
}

func TestSessionConstructionFailure(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(443)
	if _, err := pool.createSessionHelper(key, false, nil, nil); err == nil {
		t.Fatal("accepted a missing datagram socket")
	}
	if len(pool.allSessions) != 0 || len(pool.activeSessions) != 0 || len(pool.activeCryptoConfigMap) != 0 {
		t.Fatal("failed constructor retained a session or configuration handle")
	}
	// The failed attempt must leave a new construction for the same key usable.
	s := registerSession(t, pool, key)
	if s.h3.SendControlStream == nil || s.h3.QpackEncoderSendStream == nil || s.h3.QpackDecoderSendStream == nil || s.h3.MaxInboundHeaderListSize != quicMaxHeaderListSize {
		t.Fatal("session returned before initializing HTTP/3")
	}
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
	if pool.hasActiveSession(key.SessionKey) || len(pool.allSessions) != 1 {
		t.Fatal("unconfirmed session must be registered without an alias")
	}
	session.mu.Lock()
	session.h3.OnHttp3GoAway(0)
	session.mu.Unlock()
	if err := pool.activateSession(key, session); err != base.ERR_CONNECTION_CLOSED {
		t.Fatal(err)
	}
	_ = session.Close()
	if len(pool.activeSessions) != 0 || len(pool.allSessions) != 0 || len(pool.activeCryptoConfigMap) != 0 {
		t.Fatal("failed handoff retained a session or configuration")
	}
}

func TestCloseAllSessionsKeepsPool(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(443)
	retired := activateTestSession(t, pool, key)
	retired.mu.Lock()
	retired.h3.OnHttp3GoAway(4)
	retired.mu.Unlock()
	active := activateTestSession(t, pool, key)
	owner := active.cryptoConfigHandle.owner
	pool.closeAllSessions(base.ERR_CONNECTION_CLOSED, core.QUICConnectionCancelled)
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
		if s.err != base.ERR_ABORTED || !errors.As(s.conn.Err(), &closeFrame) || closeFrame.Application || closeFrame.Code != 0 ||
			closeFrame.InternalCode() != 70 || closeFrame.Reason != "net error" || closeFrame.FrameType != 0 {
			t.Fatalf("pool shutdown: net error %v, transport %+v", s.err, s.conn.Err())
		}
	}
}

// A late OnConnectionClosed must not unmap a replacement session.
// Delay the notification itself without blocking the shared sequence.
func TestQUICSessionClosedBeforePoolNotification(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(443)
	old := activateTestSession(t, pool, key)
	pool.network.Resolve = func(context.Context) (socket.ServiceEndpoint, error) {
		return socket.ServiceEndpoint{}, base.ERR_NAME_NOT_RESOLVED
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var current *Session
	posted := make(chan struct{})
	old.conn.SetOnClosed(func() { close(posted) })
	func() {
		if err := old.conn.CloseWithQuicError(core.QUICConnectionCancelled, "close transport"); err != nil {
			t.Fatal(err)
		}
		if _, err := acquire(ctx, pool, key, nil); err != base.ERR_NAME_NOT_RESOLVED {
			t.Fatalf("request did not start a new job after transport close: %v", err)
		}
		current = activateTestSession(t, pool, key)
		<-posted
		pool.Runner.PostTask(old.onConnectionClosed)
	}()
	select {
	case <-old.done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if s, err := acquire(ctx, pool, key, nil); err != nil || s != current {
		t.Fatalf("late close removed the replacement: %v", err)
	}
}

// Use a real pending header callback so close ordering covers the handle
// and its stream, including detachment before the posted notification.
func onStreamClose(t *testing.T, s *Session, done func()) {
	t.Helper()
	st := newTestClientStream(t, s)
	s.active[st.ID()] = st
	_, err := st.ReadInitialHeaders(func(_ *common.HttpHeaderBlock, err error) {
		if err != net.ErrClosed {
			t.Errorf("read headers on close: %v", err)
		}
		done()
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
	onStreamClose(t, s, func() {
		called = true
		pool.mu.Lock()
		defer pool.mu.Unlock()
		if pool.activeSessions[key.SessionKey] == s {
			t.Error("alias still active in close callback")
		}
		if _, ok := pool.allSessions[s]; !ok {
			t.Error("session destroyed before close callback")
		}
	})
	_ = s.Close()
	if !called {
		t.Fatal("missing close callback")
	}
}

func TestSessionUnmapAfterReplacement(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		pool := testSessionPool(t)
		key := testSessionAliasKey(443)
		old := activateTestSession(t, pool, key)
		attached := old.createHandle()
		old.mu.Lock()
		old.h3.OnHttp3GoAway(4)
		old.mu.Unlock()
		if pool.hasActiveSession(key.SessionKey) || !attached.IsConnected() {
			t.Fatal("GOAWAY must only unmap the alias")
		}
		if late := old.createHandle(); late.IsConnected() || late.session != nil {
			t.Fatal("GOAWAY accepted a new session handle")
		}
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
	pending := SessionRequest{session: oldA.createHandle()}
	pool.clockSkewDetector.lastWallTime = pool.clockSkewDetector.lastWallTime.Add(-2 * time.Second)
	pool.network.Resolve = func(context.Context) (socket.ServiceEndpoint, error) {
		return socket.ServiceEndpoint{}, base.ERR_NAME_NOT_RESOLVED
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := acquire(ctx, pool, a, nil); err != base.ERR_NAME_NOT_RESOLVED {
		t.Fatalf("no new attempt after clock skew: %v", err)
	}
	if pending.ReleaseSessionHandle().session != oldA || !oldA.IsConnected() || !oldB.IsConnected() || len(pool.activeSessions) != 0 || len(pool.allSessions) != 2 {
		t.Fatal("clock skew detached a live handle or left an active alias")
	}
	current := activateTestSession(t, pool, a)
	if current.cryptoConfigHandle.getConfig() != handleA.getConfig() || handleA.owner.numRefs != 2 || handleB.owner.numRefs != 1 || len(pool.activeCryptoConfigMap) != 2 || !pool.recentCryptoConfigMap.Empty() {
		t.Fatal("incorrect configuration lifetime after clock skew")
	}
	_ = oldB.Close()
	if len(pool.activeCryptoConfigMap) != 1 || pool.recentCryptoConfigMap.Size() != 1 || handleB.owner.numRefs != 0 {
		t.Fatal("connection did not release its configuration on close")
	}
	_ = oldA.Close()
	if handleA.owner.numRefs != 1 || pool.findExistingSession(a.SessionKey) != current {
		t.Fatal("old session released its replacement")
	}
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
	job := newDirectJob(pool, key, pool.createCryptoConfigHandle(newQuicCryptoClientConfigKey(key.SessionKey)))
	requests := []*SessionRequest{NewSessionRequest(pool), NewSessionRequest(pool), NewSessionRequest(pool)}
	first, second, removed := requests[0], requests[1], requests[2]
	pool.activeJobs[key.SessionKey] = job
	defer delete(pool.activeJobs, key.SessionKey)
	results := make([]chan error, len(requests))
	for i, r := range requests {
		r.sessionKey = key.SessionKey
		result := make(chan error, 1)
		results[i] = result
		r.callback = func(err error) { result <- err }
		job.addRequest(r)
	}
	firstResult, removedResult := results[0], results[2]
	removed.reset()
	session := registerSession(t, pool, key)
	if job.cryptoConfigHandle.owner.numRefs != 2 || pool.hasActiveSession(key.SessionKey) {
		t.Fatal("job and unconfirmed session must own independent handles")
	}
	if err := pool.activateSession(key, session); err != nil {
		t.Fatal(err)
	}
	pool.Runner.Call(func() { pool.onJobComplete(job, nil) })
	if err := <-results[1]; err != nil {
		t.Fatal(err)
	}
	if err := <-firstResult; err != nil {
		t.Fatal(err)
	}
	if job.cryptoConfigHandle.owner.numRefs != 1 {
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
	session.mu.Lock()
	session.h3.OnHttp3GoAway(4)
	session.mu.Unlock()
	if session.CanOpenStream() || pool.hasActiveSession(key.SessionKey) {
		t.Fatal("GOAWAY did not remove stream eligibility")
	}
	handle := first.ReleaseSessionHandle()
	if handle == nil || handle.session != session || first.session != nil {
		t.Fatal("live handle not transferred")
	}
	if err := handle.requestStreamAndWait(context.Background(), nil); err != base.ERR_CONNECTION_CLOSED {
		t.Fatal("GOAWAY allowed a new stream", err)
	}
	second.reset()
	if second.session != nil || !session.IsConnected() || len(pool.allSessions) != 1 {
		t.Fatal("releasing handles disposed a going-away session")
	}
	_ = session.Close()
	if len(pool.allSessions) != 0 || job.cryptoConfigHandle.owner.numRefs != 0 || pool.recentCryptoConfigMap.Size() != 1 {
		t.Fatal("closed session retained its configuration")
	}
}

func TestSessionHandlesClosedBeforePostedCallbacks(t *testing.T) {
	pool := testSessionPool(t)
	session := activateTestSession(t, pool, testSessionAliasKey(443))
	handle := session.createHandle()
	pending := SessionRequest{session: session.createHandle()}
	called := false
	onStreamClose(t, session, func() {
		called = true
		if handle.IsConnected() || pending.ReleaseSessionHandle() != nil {
			t.Error("close task observed a live session handle")
		}
	})
	_ = session.Close()
	if !called {
		t.Fatal("close task did not run")
	}
}

func TestQUICDetachedHandle(t *testing.T) {
	pool := testSessionPool(t)
	session := registerSession(t, pool, testSessionAliasKey(443))
	r := &SessionRequest{session: session.createHandle()}
	_ = session.Close()
	if r.ReleaseSessionHandle() != nil || r.session == nil {
		t.Fatal("released detached handle")
	}
	r.reset()
	if r.session != nil {
		t.Fatal("detached handle not released")
	}
}

// Once the completion has run, a caller that wakes up with both signals
// ready must see its result. No completed callback remains on the request.
func TestQUICSessionCompletionBeforeCancellation(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(443)
	pool.network.Resolve = func(context.Context) (socket.ServiceEndpoint, error) {
		return socket.ServiceEndpoint{}, base.ERR_NAME_NOT_RESOLVED
	}
	for i := 0; i < 16; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		request := NewSessionRequest(pool)
		k := key.SessionKey
		err := request.requestAndWait(ctx, key.Destination, k.ProxyChain, k.NetworkAnonymizationKey, url.NewGURL(key.Destination.Serialize()), func() {
			// Wait for publication under the job lock before canceling.
			pool.mu.Lock()
			job := pool.activeJobs[k]
			pool.mu.Unlock()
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
	pool.network.Resolve = func(context.Context) (socket.ServiceEndpoint, error) {
		return socket.ServiceEndpoint{}, base.ERR_NAME_NOT_RESOLVED
	}
	start := func(r *SessionRequest, done func(error)) {
		k := key.SessionKey
		rv := r.Request(context.Background(), key.Destination, k.ProxyChain, k.NetworkAnonymizationKey, url.NewGURL(key.Destination.Serialize()), done)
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
				pool.CancelRequest(sibling)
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
	pool.network.Resolve = func(context.Context) (socket.ServiceEndpoint, error) {
		resolved.Add(1)
		return socket.ServiceEndpoint{}, base.ERR_NAME_NOT_RESOLVED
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
		pool.mu.Lock()
		if request.callback != nil || request.pool != nil || len(pool.activeJobs) != 0 || len(pool.activeCryptoConfigMap) != 0 {
			t.Error("completed request retained an active job, callback or configuration")
		}
		pool.mu.Unlock()
	}
}

func TestDirectJobRequiresFinalHostResult(t *testing.T) {
	for _, resolve := range []bool{true, false} {
		pool := testSessionPool(t)
		pool.network.Resolve = func(context.Context) (socket.ServiceEndpoint, error) {
			if resolve {
				return socket.ServiceEndpoint{}, base.ERR_IO_PENDING
			}
			return socket.ServiceEndpoint{AddrPort: proxyEndpoint}, nil
		}
		pool.network.Dial = func(context.Context, string, netip.AddrPort) (net.Conn, error) {
			return nil, base.ERR_IO_PENDING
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
			pool.network.Resolve = func(jobCtx context.Context) (socket.ServiceEndpoint, error) {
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
			pool.mu.Lock()
			job := pool.activeJobs[key.SessionKey]
			pool.mu.Unlock()
			if job == nil || job.key != key {
				t.Fatal("wrong QUIC destination or key")
			}
			if mode == "cancel-last" || mode == "no-waiters" || mode == "shutdown" {
				cancel()
				if a := <-one; !errors.Is(a.err, context.Canceled) || a.s != nil {
					t.Fatalf("cancel: %+v", a)
				}
				pool.mu.Lock()
				alive := pool.activeJobs[key.SessionKey] == job && len(job.requests) == 0 && len(pool.activeSessions) == 0
				pool.mu.Unlock()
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
			if len(pool.allSessions) != 1 || active.cryptoConfigHandle.owner.numRefs != 1 {
				t.Fatal("session must retain the only remaining crypto handle")
			}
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
		rv = r.Request(ctx, destination, chain, key, u, func(err error) { done <- err })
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
				pool.CancelRequest(r)
				done <- ctx.Err()
			}
		})
		rv = <-done
	}
	return rv
}
