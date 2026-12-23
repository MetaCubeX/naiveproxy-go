package socket

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

func TestConnectJobPassSocket(t *testing.T) {
	var job ConnectJob
	if job.PassSocket() != nil {
		t.Fatal("handoff without a connected socket")
	}
	conn := new(poolSocket)
	job.SetSocket(conn)
	if job.PassSocket() != conn || job.PassSocket() != nil || conn.closed.Load() != 0 {
		t.Fatal("socket was closed or ownership was not transferred exactly once")
	}
}

func TestConnectJobTimeoutDropsSocket(t *testing.T) {
	r := testRunner(t)
	parent := context.Background()
	job := ConnectJob{Context: parent, Runner: r, timeoutDuration: time.Hour}
	conn := new(poolSocket)
	var stage context.Context
	_, rv := testutil.Await(r, func(done func(StreamSocket, error)) (StreamSocket, error) {
		job.Delegate = func(rv error) { done(job.PassSocket(), rv) }
		job.ConnectJobImpl = &testutil.ConnectJob{Start: func() error {
			job.SetSocket(conn)
			job.ResetTimer(time.Microsecond)
			stage = job.Context
			return base.ERR_IO_PENDING
		}}
		return nil, job.Connect()
	})
	r.Close()
	if rv != base.ERR_TIMED_OUT || job.PassSocket() != nil || conn.closed.Load() != 1 || job.Context != parent ||
		stage.Err() != context.DeadlineExceeded || job.Delegate != nil || job.TimerIsRunning() {
		t.Fatalf("timeout: %v, closes=%d, stage=%v", rv, conn.closed.Load(), stage.Err())
	}
}

func TestConnectJobTimers(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	r := testRunner(t)
	job := ConnectJob{Context: parent, Runner: r, timeoutDuration: time.Hour}
	r.Call(func() {
		impl := &testutil.ConnectJob{}
		job.ConnectJobImpl = impl
		impl.Start = func() error {
			first := job.Context
			deadline, ok := first.Deadline()
			want, _ := parent.Deadline()
			if !job.TimerIsRunning() || !ok || !deadline.Equal(want) {
				t.Error("missing timer or extended caller deadline")
			}
			job.ResetTimer(0)
			if job.TimerIsRunning() || job.Context != parent || first.Err() != context.Canceled {
				t.Error("stage timer still running")
			}
			job.ResetTimer(time.Microsecond)
			// Even an overdue task cannot interrupt a synchronous result.
			return nil
		}
		rv := job.Connect()
		if rv != nil || job.TimerIsRunning() || job.Context != parent || parent.Err() != nil {
			t.Errorf("job deadline: %v", rv)
		}
		impl.Start = func() error { cancel(); return job.Context.Err() }
		rv = job.Connect()
		if rv != context.Canceled {
			t.Errorf("caller cancellation: %v", rv)
		}
		ctx, cancelDeadline := context.WithTimeout(context.Background(), -time.Second)
		defer cancelDeadline()
		job.Context = ctx
		impl.Start = func() error { return job.Context.Err() }
		rv = job.Connect()
		if rv != context.DeadlineExceeded {
			t.Errorf("caller deadline: %v", rv)
		}
	})
}

func TestTransportConnectJobLateDial(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		r := testRunner(t)
		conn, peer := net.Pipe()
		defer peer.Close()
		entered := make(chan context.Context, 1)
		release := make(chan struct{})
		job := newTransportConnectJob(context.Background(), Network{
			Dial: func(ctx context.Context, _ string, _ netip.AddrPort) (net.Conn, error) {
				entered <- ctx
				<-release
				return conn, nil
			},
		}, r, &ServiceEndpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:443")})
		job.timeoutDuration = time.Millisecond
		result := make(chan error, 1)
		job.Delegate = func(rv error) { result <- rv }
		r.Call(func() {
			if rv := job.Connect(); rv != base.ERR_IO_PENDING {
				t.Errorf("Connect returned %v", rv)
			}
		})
		ctx := <-entered
		select {
		case rv := <-result:
			if rv != base.ERR_TIMED_OUT || ctx.Err() != context.DeadlineExceeded {
				t.Errorf("timeout: %v, dial context: %v", rv, ctx.Err())
			}
		case <-time.After(2 * time.Second):
			t.Error("timeout waited for the host dialer")
		}
		if shutdown {
			r.Close()
		}
		close(release)
		_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("late socket was not closed after timeout (shutdown=%t): %v", shutdown, err)
		}
		r.Close()
		if len(result) != 0 || job.PassSocket() != nil {
			t.Fatal("late completion escaped the timed-out job")
		}
	}
}

func TestTCPEndpointExhaustion(t *testing.T) {
	for _, tc := range []struct {
		dns, dial error
		want      error
	}{
		{dns: base.ERR_NAME_NOT_RESOLVED, want: base.ERR_NAME_NOT_RESOLVED},
		{dial: base.ERR_CONNECTION_REFUSED, want: base.ERR_CONNECTION_REFUSED},
		{dial: base.ERR_NETWORK_IO_SUSPENDED, want: base.ERR_NETWORK_IO_SUSPENDED},
		{},
	} {
		var job *ConnectJob
		var calls int
		addr := netip.MustParseAddrPort("[::1]:8443")
		conn := new(trackedTCPConn)
		network := Network{
			Resolve: func(ctx context.Context) (ServiceEndpoint, error) {
				if state, connected := job.GetLoadState(), job.HasEstablishedConnection(); state != base.LoadStateResolvingHost || connected {
					t.Errorf("during DNS: %v, %t", state, connected)
				}
				return ServiceEndpoint{AddrPort: addr}, tc.dns
			},
			Dial: func(ctx context.Context, proto string, endpoint netip.AddrPort) (net.Conn, error) {
				if state, connected := job.GetLoadState(), job.HasEstablishedConnection(); state != base.LoadStateConnecting || connected {
					t.Errorf("during connect: %v, %t", state, connected)
				}
				if calls != 0 || proto != "tcp" || endpoint != addr {
					t.Errorf("dial attempt %d: %s %s", calls, proto, endpoint)
				}
				calls++
				return conn, tc.dial
			},
		}
		runner := testRunner(t)
		job = network.NewTransportConnectJob(context.Background(), runner)
		got, err := runConnectJob(job)
		runner.Close()
		if err != tc.want || (got != nil) != (tc.want == nil) || (calls != 0) != (tc.dns == nil) || (conn.closes == 1) != (tc.dial != nil) {
			t.Fatalf("case %+v: conn=%v, err=%v, attempts=%d, closes=%d", tc, got, err, calls, conn.closes)
		}
		// TransportConnectJob hands off a connected socket immediately.
		if job.HasEstablishedConnection() || job.GetLoadState() != base.LoadStateIdle {
			t.Fatalf("transport job still active after %v", err)
		}
	}
}

func runConnectJob(job *ConnectJob) (StreamSocket, error) {
	return testutil.Await(job.Runner, func(done func(StreamSocket, error)) (StreamSocket, error) {
		result := func(rv error) (StreamSocket, error) {
			defer job.Close()
			if rv != nil {
				return nil, rv
			}
			return job.PassSocket(), nil
		}
		job.Delegate = func(rv error) { done(result(rv)) }
		rv := job.Connect()
		if rv == base.ERR_IO_PENDING {
			return nil, rv
		}
		return result(rv)
	})
}
