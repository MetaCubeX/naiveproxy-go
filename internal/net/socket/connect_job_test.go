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
	var job ConnectJob[net.Conn]
	if job.PassSocket() != nil {
		t.Fatal("handoff without a connected socket")
	}
	conn := &trackedTCPConn{}
	job.SetSocket(conn)
	if job.PassSocket() != conn || job.PassSocket() != nil || conn.closes != 0 {
		t.Fatal("socket was closed or ownership was not transferred exactly once")
	}
}

func TestConnectJobTimeoutDropsSocket(t *testing.T) {
	r := testRunner(t)
	parent := context.Background()
	job := ConnectJob[net.Conn]{Context: parent, Runner: r, timeoutDuration: time.Hour}
	conn := new(trackedTCPConn)
	var stage context.Context
	_, rv := testutil.Await(r, func(done func(net.Conn, error)) (net.Conn, error) {
		job.Delegate = func(rv error) { done(job.PassSocket(), rv) }
		return nil, job.Connect(func() error {
			job.SetSocket(conn)
			job.ResetTimer(time.Microsecond)
			stage = job.Context
			return base.ERR_IO_PENDING
		})
	})
	r.Close()
	if rv != base.ERR_TIMED_OUT || job.PassSocket() != nil || conn.closes != 1 || job.Context != parent ||
		stage.Err() != context.DeadlineExceeded || job.Delegate != nil || job.TimerIsRunning() {
		t.Fatalf("timeout: %v, closes=%d, stage=%v", rv, conn.closes, stage.Err())
	}
}

func TestConnectJobTimers(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	r := testRunner(t)
	job := ConnectJob[net.Conn]{Context: parent, Runner: r, timeoutDuration: time.Hour}
	r.Call(func() {
		rv := job.Connect(func() error {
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
		})
		if rv != nil || job.TimerIsRunning() || job.Context != parent || parent.Err() != nil {
			t.Errorf("job deadline: %v", rv)
		}
		rv = job.Connect(func() error {
			cancel()
			return job.Context.Err()
		})
		if rv != context.Canceled {
			t.Errorf("caller cancellation: %v", rv)
		}
		ctx, cancelDeadline := context.WithTimeout(context.Background(), -time.Second)
		defer cancelDeadline()
		job.Context = ctx
		rv = job.Connect(func() error { return job.Context.Err() })
		if rv != context.DeadlineExceeded {
			t.Errorf("caller deadline: %v", rv)
		}
	})
}

func TestTCPConnectJobLateDial(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		r := testRunner(t)
		conn, peer := net.Pipe()
		defer peer.Close()
		entered := make(chan context.Context, 1)
		release := make(chan struct{})
		job := newTCPConnectJob(context.Background(), Network{
			Dial: func(ctx context.Context, _ string, _ netip.AddrPort) (net.Conn, error) {
				entered <- ctx
				<-release
				return conn, nil
			},
		}, nil)
		job.Runner = r
		job.timeoutDuration = time.Millisecond
		job.endpoint = ServiceEndpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:443")}
		result := make(chan error, 1)
		job.Delegate = func(rv error) { result <- rv }
		r.Call(func() {
			if rv := job.Connect(job.connectInternal); rv != base.ERR_IO_PENDING {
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
		var progress ConnectState
		var calls int
		addr := netip.MustParseAddrPort("[::1]:8443")
		conn := new(trackedTCPConn)
		network := Network{
			Resolve: func(ctx context.Context) (ServiceEndpoint, error) {
				if state, connected := progress.snapshot(); state != base.LoadStateResolvingHost || connected {
					t.Errorf("during DNS: %v, %t", state, connected)
				}
				return ServiceEndpoint{AddrPort: addr}, tc.dns
			},
			Dial: func(ctx context.Context, proto string, endpoint netip.AddrPort) (net.Conn, error) {
				if state, connected := progress.snapshot(); state != base.LoadStateConnecting || connected {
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
		got, err := testutil.Await(runner, func(done func(net.Conn, error)) (net.Conn, error) {
			return network.ConnectTCP(context.Background(), &progress, runner, done)
		})
		runner.Close()
		if err != tc.want || (got != nil) != (tc.want == nil) || (calls != 0) != (tc.dns == nil) || (conn.closes == 1) != (tc.dial != nil) {
			t.Fatalf("case %+v: conn=%v, err=%v, attempts=%d, closes=%d", tc, got, err, calls, conn.closes)
		}
		if _, connected := progress.snapshot(); connected != (tc.want == nil) {
			t.Fatalf("established=%t after %v", connected, err)
		}
	}
}
