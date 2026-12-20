package socket

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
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
	for _, result := range []error{nil, context.DeadlineExceeded} {
		parent := context.Background()
		job := ConnectJob[net.Conn]{Context: parent, timeoutDuration: time.Nanosecond}
		conn := new(trackedTCPConn)
		rv := job.Connect(func() error {
			<-job.Context.Done()
			job.SetSocket(conn)
			return result
		})
		if rv != base.ERR_TIMED_OUT || job.PassSocket() != nil || conn.closes != 1 || job.Context != parent {
			t.Errorf("late result %v: rv=%v closes=%d", result, rv, conn.closes)
		}
	}
}

func TestConnectJobTimers(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	job := ConnectJob[net.Conn]{Context: parent, timeoutDuration: time.Hour}
	rv := job.Connect(func() error {
		first := job.Context
		if first == parent {
			t.Fatal("missing timer")
		}
		job.ResetTimer(0)
		if job.Context != parent || first.Err() != context.Canceled {
			t.Fatal("stage timer still running")
		}
		job.ResetTimer(time.Nanosecond)
		<-job.Context.Done()
		return job.Context.Err()
	})
	if rv != base.ERR_TIMED_OUT || job.Context != parent || parent.Err() != nil {
		t.Fatalf("job deadline: %v", rv)
	}
	rv = job.Connect(func() error {
		cancel()
		return job.Context.Err()
	})
	if rv != context.Canceled {
		t.Fatalf("caller cancellation: %v", rv)
	}
	ctx, cancelDeadline := context.WithTimeout(context.Background(), -time.Second)
	defer cancelDeadline()
	job.Context = ctx
	rv = job.Connect(func() error { return job.Context.Err() })
	if rv != context.DeadlineExceeded {
		t.Fatalf("caller deadline: %v", rv)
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
					t.Fatalf("during DNS: %v, %t", state, connected)
				}
				return ServiceEndpoint{AddrPort: addr}, tc.dns
			},
			Dial: func(ctx context.Context, proto string, endpoint netip.AddrPort) (net.Conn, error) {
				if state, connected := progress.snapshot(); state != base.LoadStateConnecting || connected {
					t.Fatalf("during connect: %v, %t", state, connected)
				}
				if calls != 0 || proto != "tcp" || endpoint != addr {
					t.Fatalf("dial attempt %d: %s %s", calls, proto, endpoint)
				}
				calls++
				return conn, tc.dial
			},
		}
		got, err := network.ConnectTCP(context.Background(), &progress)
		if err != tc.want || (got != nil) != (tc.want == nil) || (calls != 0) != (tc.dns == nil) || (conn.closes == 1) != (tc.dial != nil) {
			t.Fatalf("case %+v: conn=%v, err=%v, attempts=%d, closes=%d", tc, got, err, calls, conn.closes)
		}
		if _, connected := progress.snapshot(); connected != (tc.want == nil) {
			t.Fatalf("established=%t after %v", connected, err)
		}
	}
}
