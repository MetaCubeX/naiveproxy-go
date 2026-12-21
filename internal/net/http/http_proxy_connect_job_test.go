package http

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func testChain(scheme base.ProxyScheme, port uint16) base.ProxyChain {
	servers := []base.ProxyServer{base.NewProxyServer(scheme, base.HostPortPair{Host: "proxy.test", Port: port})}
	if scheme == base.SchemeQUIC {
		return base.ProxyChainForIPProtection(servers)
	}
	return base.NewProxyChain(servers)
}

type jobTransport struct {
	ClientSocketFactory
	connect func(context.Context) (ssl.ClientSocket, error)
}

func (t *jobTransport) NewSSLConnectJob(ctx context.Context, client *ssl.ClientContext, _ socket.SSLSocketParams) *socket.ConnectJob {
	job := &socket.ConnectJob{Context: ctx, Runner: client.Runner}
	job.ConnectJobImpl = &testutil.ConnectJob{
		Start: func() error {
			socket, rv := t.connect(ctx)
			job.SetSocket(socket)
			return rv
		},
	}
	return job
}

type negotiatedSocket struct {
	protocol string
	testutil.SSLClientSocket
	closed   atomic.Int32
	prefaces atomic.Int32
	done     chan struct{}
}

func (c *negotiatedSocket) NegotiatedProtocol() string { return c.protocol }
func (c *negotiatedSocket) Close() error {
	if c.closed.Add(1) == 1 {
		close(c.done)
	}
	return c.Conn.Close()
}

func (c *negotiatedSocket) WriteAsync(buf []byte, done func(int, error)) (int, error) {
	if bytes.HasPrefix(buf, []byte(wire.ConnectionHeaderPrefix)) {
		c.prefaces.Add(1)
	}
	return c.SSLClientSocket.WriteAsync(buf, done)
}

type acquired struct {
	socket base.StreamSocket
	stream spdy.ClientStream
	err    error
}

type testNetwork struct {
	*NetworkSession
	networkAnonymizationKey base.NetworkAnonymizationKey
}

func newTestNetwork(chain base.ProxyChain, transport ClientSocketFactory) *testNetwork {
	return &testNetwork{NewNetworkSession(NewNetworkSessionParams(), NetworkSessionContext{Runner: testutil.NewTaskRunner(), Chain: chain, ClientSocketFactory: transport}), base.CreateTransient()}
}

// Stop each job between its first lookup and the ALPN completion so
// the two handshakes can be delivered in either order on the sequence.
func beginTLS(ctx context.Context, s *testNetwork) (*httpProxyConnectJob, error) {
	params := s.createProxyParams(base.HostPortPair{}, s.Chain.Length()-1, s.networkAnonymizationKey)
	job := newHTTPProxyConnectJob(ctx, s.NetworkSession, params)
	if err := job.doBeginConnect(); err != nil {
		return nil, err
	}
	return job, job.doTransportConnect()
}

func finishTLS(job *httpProxyConnectJob, err error) acquired {
	if job == nil {
		return acquired{err: err}
	}
	defer job.ResetTimer(0)
	if err = job.doTransportConnectComplete(err); err != nil {
		return acquired{err: err}
	}
	if job.nextState == jobSpdyProxyCreateStream {
		if err = job.doSpdyProxyCreateStream(); err != nil {
			return acquired{err: err}
		}
		return acquired{stream: job.spdyStreamRequest.ReleaseStream()}
	}
	return acquired{socket: job.nestedConnectJob.PassSocket()}
}

// Hold the dial result across HttpProxyConnectJob destruction. The backup
// timer must see the live nested state and a late socket must not enter TLS.
func TestProxyConnectJobAbandonsPendingTransport(t *testing.T) {
	for _, scheme := range []base.ProxyScheme{base.SchemeHTTP, base.SchemeHTTPS} {
		client, peer := net.Pipe()
		defer peer.Close()
		raw := &closeCountingSocket{Conn: client}
		entered := make(chan context.Context, 1)
		release := make(chan struct{})
		factory := NewClientSocketFactory(socket.Network{
			Resolve: func(context.Context) (socket.ServiceEndpoint, error) {
				return socket.ServiceEndpoint{AddrPort: netip.MustParseAddrPort("192.0.2.1:443")}, nil
			},
			Dial: func(ctx context.Context, _ string, _ netip.AddrPort) (net.Conn, error) {
				entered <- ctx
				<-release
				return raw, nil
			},
		})
		s := newTestNetwork(testChain(scheme, 443), factory)
		defer s.Close()
		params := s.createProxyParams(endpoint, 0, s.networkAnonymizationKey)
		job := newHTTPProxyConnectJob(context.Background(), s.NetworkSession, params)
		var callbacks int
		s.Runner.Call(func() {
			job.Delegate = func(rv error) {
				callbacks++
				if rv != base.ERR_TIMED_OUT {
					t.Errorf("proxy result %v", rv)
				}
				job.Close()
			}
			if rv := job.Connect(); rv != base.ERR_IO_PENDING || job.GetLoadState() != base.LoadStateResolvingHost || job.HasEstablishedConnection() {
				t.Errorf("unexpected state at start, result %v", rv)
			}
		})
		var dial context.Context
		select {
		case dial = <-entered:
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatal("dial did not start")
		}
		s.Runner.Call(func() {
			if job.GetLoadState() != base.LoadStateConnecting || job.HasEstablishedConnection() {
				t.Error("proxy did not follow nested TCP progress")
			}
			job.NotifyDelegateOfCompletion(base.ERR_TIMED_OUT)
			if job.nestedConnectJob != nil || dial.Err() == nil {
				t.Error("abandoned transport retained its job or context")
			}
		})
		close(release)
		_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, err := peer.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("late socket: read %d, %v", n, err)
		}
		s.Close()
		if callbacks != 1 || raw.closes.Load() != 1 {
			t.Fatalf("callbacks=%d transport closes=%d", callbacks, raw.closes.Load())
		}
	}
}

func TestNestedSSLSocketOnTransportError(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	sock := &negotiatedSocket{protocol: "h2", done: make(chan struct{})}
	sock.Conn = client
	transport := &jobTransport{connect: func(context.Context) (ssl.ClientSocket, error) {
		return sock, base.ERR_CERT_AUTHORITY_INVALID
	}}
	p := newTestNetwork(testChain(base.SchemeHTTPS, 443), transport)
	defer p.Close()
	dst := url.SchemeHostPort{Scheme: "http", Host: "target.test", Port: 443}
	conn, err := p.connect(context.Background(), dst, p.networkAnonymizationKey)
	if conn != nil || !errors.Is(err, base.ERR_PROXY_CERTIFICATE_INVALID) || !errors.Is(err, base.ERR_CERT_AUTHORITY_INVALID) {
		t.Fatalf("unexpected certificate failure %v %v", conn, err)
	}
	select {
	case <-sock.done:
	case <-time.After(time.Second):
		t.Fatal("failed transport was not closed")
	}
	if sock.closed.Load() != 1 || sock.prefaces.Load() != 0 {
		t.Fatalf("closed %d times, sent %d prefaces", sock.closed.Load(), sock.prefaces.Load())
	}
}

func TestParallelTLSJobs(t *testing.T) {
	for _, protocol := range []string{"http/1.1", "h2"} {
		t.Run(protocol, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var calls atomic.Int32
			var sockets [2]negotiatedSocket
			for i := range sockets {
				client, peer := net.Pipe()
				sockets[i].Conn = client
				sockets[i].done = make(chan struct{})
				defer peer.Close()
				go io.Copy(io.Discard, peer)
			}
			transport := new(jobTransport)
			pool := newTestNetwork(testChain(base.SchemeHTTPS, 443), transport)
			defer pool.Close()
			transport.connect = func(context.Context) (ssl.ClientSocket, error) {
				i := calls.Add(1) - 1
				sockets[i].protocol = protocol
				sockets[i].Runner = pool.Runner
				return &sockets[i], nil
			}
			var first, second acquired
			pool.Runner.Call(func() {
				slow, err := beginTLS(ctx, pool)
				second = finishTLS(beginTLS(ctx, pool))
				first = finishTLS(slow, err)
			})
			fast, stream, err := second.socket, second.stream, second.err
			if err != nil || first.err != nil || calls.Load() != 2 {
				t.Fatalf("slow=%v fast=%v handshakes=%d", first.err, err, calls.Load())
			}
			if protocol == "http/1.1" {
				if fast != &sockets[1] || first.socket != &sockets[0] || stream != nil || first.stream != nil {
					t.Fatal("exclusive sockets were interchanged or pooled")
				}
				_ = fast.Close()
				_ = first.socket.Close()
				return
			}
			if stream == nil || first.stream == nil || first.stream == stream {
				t.Fatal("expected two independent streams")
			}
			select {
			case <-sockets[0].done:
			case <-ctx.Done():
				t.Fatal("redundant transport was not closed")
			}
			if sockets[0].closed.Load() != 1 || sockets[1].closed.Load() != 0 {
				t.Fatal("wrong TLS connection discarded after second pool check")
			}
			pool.Runner.Call(func() { first.stream.Cancel(base.ERR_ABORTED); pool.CloseIdleConnections() })
			if sockets[1].closed.Load() != 0 {
				t.Fatal("session still has a created stream")
			}
			pool.Runner.Call(func() { stream.Cancel(base.ERR_ABORTED); pool.CloseIdleConnections() })
			select {
			case <-sockets[1].done:
			case <-ctx.Done():
				t.Fatal("lost idle session")
			}
			if sockets[0].prefaces.Load() != 0 || sockets[1].prefaces.Load() != 1 {
				t.Fatal("negotiated redundant session sent a second HTTP/2 preface")
			}
		})
	}
}

func TestAuthChallengeStopsConnectTimer(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		var j httpProxyConnectJob
		j.Runner = testutil.NewTaskRunner()
		ctx := context.Background()
		var timer context.Context
		var result error
		calls := 0
		j.Runner.Call(func() {
			j.Context = ctx
			j.Delegate = func(rv error) {
				calls++
				result = rv
			}
			j.ResetTimer(time.Minute)
			timer = j.Context
			rv := j.doHTTPProxyConnectComplete(base.ERR_PROXY_AUTH_REQUESTED)
			if rv != base.ERR_IO_PENDING || calls != 0 || !j.TimerIsRunning() {
				t.Errorf("inline challenge: %v, calls=%d, timer=%v", rv, calls, j.TimerIsRunning())
			}
			if timeout {
				j.NotifyDelegateOfCompletion(base.ERR_TIMED_OUT)
			}
		})
		// Join the posted task even if the timeout invalidated it.
		j.Runner.Call(func() {
			if j.TimerIsRunning() || timer.Err() == nil || j.Context != ctx {
				t.Error("timer retained on fixed proxy authentication failure")
			}
		})
		j.Runner.Close()
		want := base.ERR_PROXY_AUTH_REQUESTED
		if timeout {
			want = base.ERR_TIMED_OUT
		}
		if calls != 1 || result != want {
			t.Fatalf("timeout=%t: calls=%d result=%v, want %v", timeout, calls, result, want)
		}
	}
}

type pendingTLSJob struct {
	ClientSocketFactory
	started chan socket.SSLSocketParams
	unblock chan struct{}
}

func (t *pendingTLSJob) NewSSLConnectJob(ctx context.Context, client *ssl.ClientContext, params socket.SSLSocketParams) *socket.ConnectJob {
	job := &socket.ConnectJob{Context: ctx, Runner: client.Runner}
	job.ConnectJobImpl = &testutil.ConnectJob{
		Start: func() error {
			go func() {
				conn, err := t.connect(ctx, params)
				client.Runner.PostTask(func() {
					if job.Delegate != nil {
						job.SetSocket(conn)
						job.NotifyDelegateOfCompletion(err)
					}
				})
			}()
			return base.ERR_IO_PENDING
		},
	}
	return job
}

func (t *pendingTLSJob) connect(ctx context.Context, params socket.SSLSocketParams) (ssl.ClientSocket, error) {
	select {
	case t.started <- params:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.unblock:
		return nil, base.ERR_CONNECTION_FAILED
	}
}

func TestNetworkKeyRotationDuringTLSJob(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	transport := &pendingTLSJob{started: make(chan socket.SSLSocketParams), unblock: make(chan struct{})}
	s := NewNetworkSession(NewNetworkSessionParams(), NetworkSessionContext{Runner: testutil.NewTaskRunner(), Chain: testChain(base.SchemeHTTPS, 443), ClientSocketFactory: transport})
	defer s.Close()
	endpoint := url.SchemeHostPort{Scheme: "http", Host: "example.test", Port: 443}
	result := make(chan error, 2)
	old, newKey := base.CreateTransient(), base.CreateTransient()
	for _, key := range []base.NetworkAnonymizationKey{old, newKey} {
		go func(key base.NetworkAnonymizationKey) {
			_, err := s.connect(ctx, endpoint, key)
			result <- err
		}(key)
		select {
		case params := <-transport.started:
			if params.NetworkAnonymizationKey != key {
				t.Fatal("TLS job used another request's network key")
			}
		case err := <-result:
			t.Fatalf("pending TLS job ended during rotation: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		s.Runner.Call(s.CloseIdleConnections)
	}
	close(transport.unblock)
	for i := 0; i < 2; i++ {
		if err := <-result; !errors.Is(err, base.ERR_CONNECTION_FAILED) {
			t.Fatal(err)
		}
	}
	s.Close()
	if _, err := s.connect(ctx, endpoint, old); !errors.Is(err, net.ErrClosed) {
		t.Fatal("late TLS job accepted after shutdown", err)
	}
}

func (s *NetworkSession) connect(ctx context.Context, endpoint url.SchemeHostPort, key base.NetworkAnonymizationKey) (socket.StreamSocket, error) {
	return testutil.Await(s.Runner, func(done func(socket.StreamSocket, error)) (socket.StreamSocket, error) {
		params := s.createProxyParams(base.HostPortPairFromSchemeHostPort(endpoint), s.Chain.Length()-1, key)
		job := newHTTPProxyConnectJob(ctx, s, params)
		result := func(err error) (socket.StreamSocket, error) {
			defer job.Close()
			return job.PassSocket(), err
		}
		job.Delegate = func(err error) { done(result(err)) }
		rv := job.Connect()
		if rv == base.ERR_IO_PENDING {
			return nil, rv
		}
		return result(rv)
	})
}
