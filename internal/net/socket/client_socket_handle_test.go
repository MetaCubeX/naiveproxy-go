package socket

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

func (r *poolRequest) init(p *Pool, port int, connect blockingConnect) error {
	return r.start(p, preamble(port), base.Highest, true, connect)
}

func TestReinitPendingHandle(t *testing.T) {
	p := testPool(t, 1, 1)
	defer p.Close()
	var r poolRequest
	finish := make(chan struct{})
	s := new(poolSocket)
	s.idle.Store(true)
	if rv := r.init(p, 1, func(ctx context.Context, _ *testutil.ConnectJob) (StreamSocket, error) {
		select {
		case <-finish:
			return s, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}); rv != base.ERR_IO_PENDING {
		t.Fatal(rv)
	}
	previous := r.done
	// Init cancels the old request but leaves its job in the group.
	// At the group limit this request can only receive the old job.
	if rv := r.init(p, 1, newSocket); rv != base.ERR_IO_PENDING {
		t.Fatal(rv)
	}
	close(finish)
	r.wait(t, nil)
	if !r.initialized || r.Socket != s || r.CancelRequest(true) {
		t.Fatal("completed job was not transferred to its new owner")
	}
	select {
	case <-previous:
		t.Fatal("replaced request completed")
	default:
	}
	// A second Init releases the initialized socket, then takes it back
	// synchronously without posting a callback.
	if rv := r.init(p, 1, newSocket); rv != nil || r.Socket != s || !r.initialized || r.callback != nil {
		t.Fatalf("failed synchronous reuse: %v", rv)
	}
	s.idle.Store(false)
	r.Reset()
	r.Reset()
	if s.closed.Load() != 1 || r.CancelRequest(true) || r.Socket != nil {
		t.Fatal("repeated reset did not release the socket exactly once")
	}
	noPoolSockets(t, p)
}

func TestResetPostedHandle(t *testing.T) {
	p := testPool(t, 2, 2)
	defer p.Close()
	var h ClientSocketHandle
	// Hold the posted tasks so that an old callback runs after the
	// same handle has a new callback waiting.
	post := func(port int, pending *callbackResultPair) *poolSocket {
		h.pool = p
		socket := new(poolSocket)
		p.handOutSocket(socket, &h, p.getOrCreateGroup(preamble(port)))
		p.pendingCallbackMap[&h] = pending
		return socket
	}
	h.callback = func(error) { t.Error("stale completion") }
	old := &callbackResultPair{handle: &h}
	first := post(1, old)
	h.Reset()
	h.Reset()
	calls := 0
	if h.callback != nil {
		t.Fatal("reset retained the old callback")
	}
	h.callback = func(error) {
		if h.callback != nil || !h.initialized {
			t.Fatal("callback ran before completion was committed")
		}
		calls++
		h.Reset()
	}
	next := &callbackResultPair{handle: &h}
	second := post(2, next)
	p.invokeUserCallback(old)
	if first.closed.Load() != 1 || second.closed.Load() != 0 || h.Socket != second || calls != 0 {
		t.Fatal("stale completion took the replacement's socket")
	}
	p.invokeUserCallback(next)
	h.Reset()
	if second.closed.Load() != 1 || calls != 1 {
		t.Fatal("replacement callback did not release its socket")
	}
	noPoolSockets(t, p)
}

func TestImmediateHandleCompletion(t *testing.T) {
	p := testPool(t, 1, 1)
	defer p.Close()
	for _, tc := range []struct {
		socket StreamSocket
		result error
	}{
		{new(poolSocket), nil},
		{nil, base.ERR_CONNECTION_FAILED},
		{new(poolSocket), base.ERR_CONNECTION_CLOSED},
	} {
		p.runner.Call(func() {
			var h ClientSocketHandle
			closed := false
			rv := h.Init(context.Background(), p, preamble(1), base.Highest, true,
				func(ctx context.Context) *ConnectJob {
					job := testPoolJob(ctx, func(j *ConnectJob) error {
						j.SetSocket(tc.socket)
						return tc.result
					})
					job.ConnectJobImpl.(*testutil.ConnectJob).OnClose = func() {
						closed = true
						if h.Socket != tc.socket || (tc.socket == nil) != (len(p.groupMap) == 0) {
							t.Error("synchronous job destroyed before socket handoff or group cleanup")
						}
					}
					return job
				}, func(error) { t.Error("callback on synchronous completion") })
			if rv != tc.result || h.Socket != tc.socket || h.initialized != (tc.socket != nil) {
				t.Errorf("immediate result %v, socket %v, initialized %t", rv, h.Socket, h.initialized)
			}
			if !closed || h.callback != nil || len(p.pendingCallbackMap) != 0 || p.connectingSocketCount != 0 {
				t.Error("immediate result left a pending connect job or callback")
			}
			h.Reset()
		})
		noPoolSockets(t, p)
	}
}

func TestResetAndCloseInitializedSocket(t *testing.T) {
	p := testPool(t, 1, 1)
	defer p.Close()
	var h ClientSocketHandle
	s := new(poolSocket)
	s.idle.Store(true)
	p.runner.Call(func() {
		h.pool = p
		p.handOutSocket(s, &h, p.getOrCreateGroup(preamble(1)))
		h.handleInitCompletion(nil)
		s.onClose = func(*poolSocket) {
			if p.handedOutSocketCount != 1 {
				t.Error("socket disconnected after its slot was released")
			}
		}
		h.ResetAndCloseSocket()
		h.Reset()
	})
	if n := s.closed.Load(); n != 1 {
		t.Fatalf("socket closed %d times", n)
	}
	noPoolSockets(t, p)
}

func TestFailedHandleCompletion(t *testing.T) {
	p := testPool(t, 1, 1)
	var r poolRequest
	s := new(poolSocket)
	for _, sock := range []StreamSocket{nil, s} {
		if rv := r.init(p, 1, func(context.Context, *testutil.ConnectJob) (StreamSocket, error) {
			return sock, base.ERR_CONNECTION_CLOSED
		}); rv != base.ERR_IO_PENDING {
			t.Fatal(rv)
		}
		r.wait(t, base.ERR_CONNECTION_CLOSED)
		if r.initialized != (sock != nil) || r.Socket != sock || r.callback != nil || (r.pool != nil) != (sock != nil) || r.CancelRequest(true) {
			t.Fatal("failure transferred incorrect socket ownership")
		}
		r.Reset()
		noPoolSockets(t, p)
	}
	p.Close()
	if rv := r.init(p, 1, newSocket); rv != net.ErrClosed || r.pool != nil || r.group != nil || s.closed.Load() != 1 {
		t.Fatalf("closed pool retained a handle: %v", rv)
	}
}

func TestCancelHandleDuringCompletion(t *testing.T) {
	p := testPool(t, 1, 1)
	defer p.Close()
	var r poolRequest
	for i := 0; i < 60; i++ {
		s := new(poolSocket)
		var result error
		if i%2 == 0 {
			result = base.ERR_CONNECTION_CLOSED
		}
		arrived := make(chan struct{})
		if rv := r.init(p, 1, func(context.Context, *testutil.ConnectJob) (StreamSocket, error) {
			close(arrived)
			if i%4 == 0 {
				return nil, result
			}
			return s, result
		}); rv != base.ERR_IO_PENDING {
			t.Fatal(rv)
		}
		<-arrived
		if !r.CancelRequest(true) {
			r.wait(t, result)
		}
		r.Reset()
		r.jobs.Wait()
		if len(r.done) != 0 || r.pool != nil || (s.closed.Load() == 1) != (i%4 != 0) {
			t.Fatal("completion and cancellation disagreed about socket ownership")
		}
		noPoolSockets(t, p)
	}
}

func TestUsedIdleTimeoutIsPerPool(t *testing.T) {
	for p, limit := range map[*Pool]time.Duration{
		testPool(t, 1, 1):                         300 * time.Second,
		newPool(testRunner(t), 1, 1, time.Minute): time.Minute,
	} {
		s := new(poolSocket)
		s.idle.Store(true)
		g := p.getOrCreateGroup(preamble(1))
		p.addIdleSocket(s, g)
		expiry := g.idleSockets.Front().Value.(*idleSocket).startTime.Add(limit)
		p.cleanupIdleSocketsInGroup(false, g, expiry.Add(-time.Microsecond))
		before := p.idleSocketCount
		p.cleanupIdleSocketsInGroup(false, g, expiry)
		at := p.idleSocketCount
		if before != 1 || at != 0 || s.closed.Load() != 1 {
			t.Errorf("idle sockets before and at %s: %d, %d", limit, before, at)
		}
		p.Close()
		noPoolSockets(t, p)
	}
}

func testPoolJob(ctx context.Context, start func(*ConnectJob) error) *ConnectJob {
	job := &ConnectJob{Context: ctx}
	job.ConnectJobImpl = &testutil.ConnectJob{
		Start:     func() error { return start(job) },
		LoadState: base.LoadStateResolvingHost,
	}
	return job
}

type blockingConnect func(context.Context, *testutil.ConnectJob) (StreamSocket, error)

func (f blockingConnect) async(p *Pool, jobs *sync.WaitGroup) ConnectJobFactory {
	return func(ctx context.Context) *ConnectJob {
		return testPoolJob(ctx, func(job *ConnectJob) error {
			jobs.Add(1)
			p.runner.RunBlocking(func() {
				defer jobs.Done()
				socket, err := f(ctx, job.ConnectJobImpl.(*testutil.ConnectJob))
				if !p.runner.Call(func() {
					if job.Delegate == nil {
						if socket != nil {
							_ = socket.Close()
						}
						return
					}
					job.SetSocket(socket)
					job.NotifyDelegateOfCompletion(err)
				}) && socket != nil {
					_ = socket.Close()
				}
			})
			return base.ERR_IO_PENDING
		})
	}
}
