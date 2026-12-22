package socket

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func testRunner(t *testing.T) *base.SingleThreadTaskRunner {
	r := testutil.NewTaskRunner()
	t.Cleanup(r.Close)
	return r
}

func testPool(t *testing.T, limit, group int) *Pool {
	return newPool(testRunner(t), limit, group, usedIdleSocketTimeout)
}

type poolSocket struct {
	netbase.StreamSocket
	idle    atomic.Bool
	closed  atomic.Int32
	onClose func(*poolSocket)
}

func (s *poolSocket) IsConnected() bool { return s.closed.Load() == 0 }
func (s *poolSocket) Close() error {
	s.closed.Add(1)
	s.idle.Store(false)
	if s.onClose != nil {
		s.onClose(s)
	}
	return nil
}
func (s *poolSocket) IsConnectedAndIdle() bool { return s.idle.Load() }

type poolRequest struct {
	ClientSocketHandle
	runner    *base.SingleThreadTaskRunner
	jobs      sync.WaitGroup
	done      chan error
	stalled   bool
	immediate bool
}

// Drive handle operations from concurrent test callers through the same
// network sequence as the real proxy.
func (r *poolRequest) start(p *Pool, id GroupID, priority netbase.RequestPriority, respectLimits bool, connect blockingConnect) (rv error) {
	r.runner = p.runner
	r.done = make(chan error, 1)
	done := r.done
	p.runner.Call(func() {
		connecting := p.connectingSocketCount
		rv = r.Init(context.Background(), p, id, priority, respectLimits, connect.async(p, &r.jobs), func(err error) { done <- err })
		r.stalled = rv == netbase.ERR_IO_PENDING && p.connectingSocketCount == connecting
	})
	return rv
}

func (r *poolRequest) Reset() { r.runner.Call(r.ClientSocketHandle.Reset) }

func (r *poolRequest) CancelRequest(cancelJob bool) (canceled bool) {
	r.runner.Call(func() { canceled = r.ClientSocketHandle.CancelRequest(cancelJob) })
	return canceled
}

func beginPoolRequest(t *testing.T, p *Pool, id GroupID, priority netbase.RequestPriority, respectLimits bool, connect blockingConnect) *poolRequest {
	t.Helper()
	r := new(poolRequest)
	rv := r.start(p, id, priority, respectLimits, connect)
	if rv != netbase.ERR_IO_PENDING {
		r.immediate = true
		r.done <- rv
	}
	return r
}

func (r *poolRequest) wait(t *testing.T, want error) {
	t.Helper()
	select {
	case err := <-r.done:
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("socket completion did not arrive")
	}
}

func newSocket(context.Context, *testutil.ConnectJob) (StreamSocket, error) {
	return &poolSocket{}, nil
}
func preamble(port int) GroupID {
	return GroupID{destination: url.SchemeHostPort{Scheme: "http", Host: "preamble", Port: uint16(port)}}
}

func noPoolSockets(t *testing.T, p *Pool) {
	t.Helper()
	p.runner.Call(func() {
		if p.socketsInUse() != 0 || len(p.groupMap) != 0 {
			t.Errorf("held %d slots and %d groups", p.socketsInUse(), len(p.groupMap))
		}
	})
}

func TestPendingRequests(t *testing.T) {
	p := testPool(t, 1, 2040)
	defer p.Close()
	a := beginPoolRequest(t, p, preamble(0), netbase.Lowest, true, newSocket)
	a.wait(t, nil)
	b := beginPoolRequest(t, p, GroupID{destination: url.SchemeHostPort{Scheme: "http", Host: "target"}}, netbase.MaximumPriority, false, newSocket)
	b.wait(t, nil)
	q := beginPoolRequest(t, p, preamble(1), netbase.Highest, true, newSocket)
	if !q.stalled {
		t.Fatal("lost soft cap")
	}
	a.Reset()
	select {
	case <-q.done:
		t.Fatal("dispatched at cap")
	default:
	}
	b.Reset()
	q.wait(t, nil)
	q.Reset()
	noPoolSockets(t, p)
}

func TestStalledGroupPriorityFIFOAndCancellation(t *testing.T) {
	p := testPool(t, 1, 2040)
	defer p.Close()
	first := beginPoolRequest(t, p, preamble(0), netbase.Lowest, true, newSocket)
	first.wait(t, nil)
	add := func(port int, priority netbase.RequestPriority) *poolRequest {
		r := beginPoolRequest(t, p, preamble(port), priority, true, newSocket)
		if !r.stalled {
			t.Fatal("unexpected immediate slot")
		}
		return r
	}
	d := add(9, netbase.Highest)
	e := add(4, netbase.Lowest)
	a := add(4, netbase.Highest)
	cancelSame := add(4, netbase.Highest)
	b := add(4, netbase.Highest)
	cancelLow := add(4, netbase.Throttled)
	c := add(7, netbase.Highest)
	if !cancelSame.CancelRequest(true) || cancelSame.CancelRequest(true) || !cancelLow.CancelRequest(true) {
		t.Fatal("cancellation")
	}
	first.Reset()
	for _, r := range []*poolRequest{a, b, c, d, e} {
		r.wait(t, nil)
		r.Reset()
	}
	noPoolSockets(t, p)
}

func TestReleaseAndCancelRace(t *testing.T) {
	p := testPool(t, 1, 2040)
	defer p.Close()
	for i := 0; i < 100; i++ {
		first := beginPoolRequest(t, p, preamble(1), netbase.Lowest, true, newSocket)
		first.wait(t, nil)
		other := beginPoolRequest(t, p, preamble(2), netbase.Highest, true, newSocket)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); first.Reset() }()
		removed := other.CancelRequest(true)
		wg.Wait()
		if !removed {
			other.wait(t, nil)
			other.Reset()
		}
		noPoolSockets(t, p)
	}
}

func TestSocketPoolAdditionalCapacity(t *testing.T) {
	for _, tc := range []struct {
		inUse, cap int
		want       socketPoolExpandability
	}{
		{-1, 2048, capped}, {0, -1, capped}, {0, 1 << 16, capped}, {1 << 16, 2048, capped},
		{2047, 2048, uncapped}, {2048, 2048, capped}, {2049, 2048, capped}, {0, 0, capped},
	} {
		if got := nextExpandabilityCommonImpl(tc.inUse, tc.cap); got != tc.want {
			t.Errorf("inUse=%d cap=%d got=%v want=%v", tc.inUse, tc.cap, got, tc.want)
		}
	}
}

func TestPreambleGroupIDOrder(t *testing.T) {
	p := testPool(t, 1, 2040)
	defer p.Close()
	first := beginPoolRequest(t, p, preamble(1), netbase.Lowest, true, newSocket)
	first.wait(t, nil)
	add := func(index int, key base.Token) *poolRequest {
		id := preamble(index)
		id.networkAnonymizationKey = key
		return beginPoolRequest(t, p, id, netbase.Lowest, true, newSocket)
	}
	d := add(3, base.Token{0x100, 0})
	c := add(3, base.Token{1, 0x100})
	a := add(2, base.Token{0xff << 56, 0})
	b := add(3, base.Token{1, 0xff})
	cancel := add(3, base.Token{0x100, 0})
	if !cancel.CancelRequest(true) {
		t.Fatal("duplicate key was not queued")
	}
	first.Reset()
	for _, r := range []*poolRequest{a, b, c, d} {
		r.wait(t, nil)
		r.Reset()
	}
	noPoolSockets(t, p)
}

func TestGroupIdleSelectionAndCaps(t *testing.T) {
	p := testPool(t, 3, 2)
	defer p.Close()
	id := GroupID{destination: url.SchemeHostPort{Scheme: "http", Host: "one.test", Port: 443}}
	a := beginPoolRequest(t, p, id, netbase.MaximumPriority, false, newSocket)
	b := beginPoolRequest(t, p, id, netbase.MaximumPriority, false, newSocket)
	a.wait(t, nil)
	b.wait(t, nil)
	first, last := a.Socket.(*poolSocket), b.Socket.(*poolSocket)
	first.idle.Store(true)
	last.idle.Store(true)
	pending := beginPoolRequest(t, p, id, netbase.Highest, true, newSocket)
	if !pending.stalled {
		t.Fatal("per-group cap")
	}
	a.Reset()
	pending.wait(t, nil)
	if pending.Socket != first {
		t.Fatal("idle not handed to waiter")
	}
	pending.Reset()
	b.Reset()
	for _, other := range []GroupID{
		{destination: url.SchemeHostPort{Scheme: "http", Host: "one.test", Port: 443}, networkAnonymizationKey: base.Token{1, 0}},
		{destination: url.SchemeHostPort{Scheme: "http", Host: "one.test", Port: 80}},
		{destination: url.SchemeHostPort{Scheme: "http", Host: "two.test", Port: 443}},
	} {
		fresh := beginPoolRequest(t, p, other, netbase.MaximumPriority, false, newSocket)
		fresh.wait(t, nil)
		if fresh.immediate {
			t.Fatal("cross-group reuse")
		}
		fresh.Reset()
	}
	winner := beginPoolRequest(t, p, id, netbase.MaximumPriority, false, newSocket)
	winner.wait(t, nil)
	if !winner.immediate || winner.Socket != last {
		t.Fatal("not the last used socket")
	}
	winner.Reset()
	p.runner.Call(func() {
		winnerGroup := p.groupMap[0]
		winnerGroup.idleSockets.Front().Value.(*idleSocket).startTime = base.TimeTicksNow().Add(-usedIdleSocketTimeout)
	})
	last.idle.Store(false)
	next := beginPoolRequest(t, p, id, netbase.MaximumPriority, false, newSocket)
	next.wait(t, nil)
	if first.closed.Load() != 1 || last.closed.Load() != 1 || next.immediate {
		t.Fatal("expired or busy idle socket retained")
	}
	next.Reset()
	noPoolSockets(t, p)
}

func TestCloseOneIdleSocketAtCapacity(t *testing.T) {
	p := testPool(t, 1, 2040)
	defer p.Close()
	first := beginPoolRequest(t, p, preamble(0), netbase.Lowest, true, newSocket)
	first.wait(t, nil)
	s := first.Socket.(*poolSocket)
	s.idle.Store(true)
	first.Reset()
	other := beginPoolRequest(t, p, preamble(1), netbase.Lowest, true, newSocket)
	other.wait(t, nil)
	if other.stalled || s.closed.Load() != 1 {
		t.Fatal("idle socket did not give up slot")
	}
	other.Reset()
	noPoolSockets(t, p)
}

func TestSynchronousBackupConnect(t *testing.T) {
	p := testPool(t, 2, 2)
	defer p.Close()
	id := GroupID{destination: url.SchemeHostPort{Scheme: "http", Host: "example", Port: 443}}
	var first *ConnectJob
	winner := new(poolSocket)
	connect := func(ctx context.Context) *ConnectJob {
		return testPoolJob(ctx, func(job *ConnectJob) error {
			if first == nil {
				first = job
				job.ConnectJobImpl.(*testutil.ConnectJob).LoadState = netbase.LoadStateConnecting
				return netbase.ERR_IO_PENDING
			}
			job.SetSocket(winner)
			return nil
		})
	}
	var h ClientSocketHandle
	calls := 0
	p.runner.Call(func() {
		rv := h.Init(context.Background(), p, id, netbase.Highest, true, connect, func(rv error) {
			calls++
			if rv != nil || h.Socket != winner || !h.initialized {
				t.Errorf("backup returned %v, socket %v", rv, h.Socket)
			}
			h.Reset()
		})
		if rv != netbase.ERR_IO_PENDING {
			t.Errorf("first connect returned %v", rv)
			return
		}
		h.group.backupJobTimer.Stop()
		h.group.onBackupJobTimerFired()
		if calls != 0 || h.Socket != winner || p.connectingSocketCount != 1 {
			t.Error("backup must assign the socket inline and post the callback")
		}
		first.NotifyDelegateOfCompletion(netbase.ERR_CONNECTION_FAILED)
	})
	noPoolSockets(t, p)
	if calls != 1 || winner.closed.Load() != 1 {
		t.Errorf("callbacks %d, socket closes %d", calls, winner.closed.Load())
	}
}

func TestBackupJobTimer(t *testing.T) {
	p := testPool(t, 2, 2)
	defer p.Close()
	id := GroupID{destination: url.SchemeHostPort{Scheme: "http", Host: "example", Port: 443}}
	var n atomic.Int32
	unblock := make(chan struct{})
	started := make(chan struct{})
	second := make(chan struct{})
	r := beginPoolRequest(t, p, id, netbase.MaximumPriority, false, func(ctx context.Context, state *testutil.ConnectJob) (StreamSocket, error) {
		s := &poolSocket{}
		if n.Add(1) == 1 {
			close(started)
			select {
			case <-unblock:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			s.idle.Store(true)
		} else {
			close(second)
		}
		return s, nil
	})
	<-started
	p.runner.Call(func() {
		g := r.group
		fire := func() {
			g.backupJobTimer.Stop()
			g.onBackupJobTimerFired()
		}
		fire()
		if g.jobs.Len() != 1 || !g.backupJobTimerIsRunning() {
			t.Error("backup during DNS")
		}
		g.jobs.Front().Value.(*ConnectJob).ConnectJobImpl.(*testutil.ConnectJob).LoadState = netbase.LoadStateConnecting
		p.socketSoftCap = 1
		p.updateExpandabilityBeforeAllocation()
		fire()
		if g.jobs.Len() != 1 || !g.backupJobTimerIsRunning() {
			t.Error("backup at pool limit")
		}
		p.socketSoftCap = 2
		p.updateExpandabilityAfterRelease()
		p.maxSocketsPerGroup = 1
		fire()
		if g.jobs.Len() != 1 || !g.backupJobTimerIsRunning() {
			t.Error("backup at group limit")
		}
		p.maxSocketsPerGroup = 2
		fire()
	})
	r.wait(t, nil)
	<-second
	close(unblock)
	r.jobs.Wait()
	reused := beginPoolRequest(t, p, id, netbase.MaximumPriority, false, newSocket)
	reused.wait(t, nil)
	if !reused.immediate || reused.Socket == r.Socket {
		t.Fatal("late success was not reusable")
	}
	r.Reset()
	reused.Reset()
	p.CloseIdleSockets()
	noPoolSockets(t, p)
}

// Filling the last slot leaves the previous expandability in force.
// A backup uses that state, even if it takes the pool over the soft cap.
func TestBackupJobAfterLastSlot(t *testing.T) {
	p := testPool(t, 2, 2)
	defer p.Close()
	pending := func(ctx context.Context, _ *testutil.ConnectJob) (StreamSocket, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	first := beginPoolRequest(t, p, preamble(1), netbase.Highest, true, pending)
	id := GroupID{destination: url.SchemeHostPort{Scheme: "http", Host: "example"}}
	last := beginPoolRequest(t, p, id, netbase.Highest, true, pending)
	var before socketPoolExpandability
	var count int
	p.runner.Call(func() {
		g := last.group
		g.backupJobTimer.Stop()
		g.jobs.Front().Value.(*ConnectJob).ConnectJobImpl.(*testutil.ConnectJob).LoadState = netbase.LoadStateConnecting
		g.onBackupJobTimerFired()
		before, count = p.expandability(), p.socketsInUse()
	})
	if before != uncapped || count != 3 {
		t.Fatalf("after backup: %v, in use: %d", before, count)
	}
	if !last.CancelRequest(true) {
		t.Fatal("last request not removed")
	}
	after, count := p.expandability(), p.socketsInUse()
	if after != capped || count != 2 {
		t.Fatalf("after forced cancellation: %v, in use: %d", after, count)
	}
	if !first.CancelRequest(false) {
		t.Fatal("first request not removed")
	}
	p.Close()
	noPoolSockets(t, p)
}

func TestNoBackupAfterConnectOrForPreamble(t *testing.T) {
	for _, id := range []GroupID{preamble(4), {destination: url.SchemeHostPort{Scheme: "http", Host: "example"}}} {
		p := testPool(t, 2, 2)
		started := make(chan struct{})
		r := beginPoolRequest(t, p, id, netbase.MaximumPriority, false, func(ctx context.Context, s *testutil.ConnectJob) (StreamSocket, error) {
			p.runner.Call(func() { s.Established = true; s.LoadState = netbase.LoadStateEstablishingProxyTunnel })
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		<-started
		p.runner.Call(func() {
			g := r.group
			if id.destination.Host == "preamble" {
				if g.backupJobTimerIsRunning() {
					t.Error("preamble timer")
				}
			} else {
				g.backupJobTimer.Stop()
				g.onBackupJobTimerFired()
				if g.jobs.Len() != 1 || g.backupJobTimerIsRunning() {
					t.Error("backup after connect")
				}
			}
		})
		p.Close()
		r.wait(t, net.ErrClosed)
		noPoolSockets(t, p)
	}
}

func TestCancelRemovesJobOnPoolSequence(t *testing.T) {
	for _, flush := range []bool{false, true} {
		p := testPool(t, 1, 1)
		p.runner.Call(func() {
			var pending *ConnectJob
			factory := func(ctx context.Context) *ConnectJob {
				pending = testPoolJob(ctx, func(*ConnectJob) error { return netbase.ERR_IO_PENDING })
				pending.Runner = p.runner
				pending.timeoutDuration = time.Hour
				return pending
			}
			var h ClientSocketHandle
			rv := h.Init(context.Background(), p, preamble(1), netbase.Highest, true, factory, func(err error) {
				if !flush || err != net.ErrClosed {
					t.Errorf("unexpected result after removal: %v", err)
				}
			})
			if rv != netbase.ERR_IO_PENDING || !pending.TimerIsRunning() {
				t.Error("expected a pending job with a timer")
				return
			}
			ctx := pending.Context
			if flush {
				p.shutdown()
			} else {
				h.CancelRequest(true)
			}
			if pending.TimerIsRunning() || pending.Delegate != nil || ctx.Err() != context.Canceled {
				t.Errorf("job survived removal (flush=%t)", flush)
			}
		})
		p.Close()
	}
}

func TestCancelPostedCallback(t *testing.T) {
	for _, disconnect := range []bool{true, false} {
		p := testPool(t, 2, 2)
		id := preamble(0)
		h := new(ClientSocketHandle)
		h.pool = p
		sock := new(poolSocket)
		sock.idle.Store(true)
		h.callback = func(error) { t.Error("canceled callback ran") }
		pending := &callbackResultPair{handle: h}
		h.group = p.getOrCreateGroup(id)
		p.handOutSocket(sock, h, h.group)
		p.pendingCallbackMap[h] = pending
		if !h.CancelRequest(disconnect) || h.Socket != nil || h.callback != nil {
			t.Fatal("completed socket not reclaimed")
		}
		p.invokeUserCallback(pending)
		if (sock.closed.Load() != 0) != disconnect {
			t.Fatal("unexpected socket reuse")
		}
		p.Close()
		if sock.closed.Load() != 1 {
			t.Fatal("socket leaked")
		}
		noPoolSockets(t, p)
	}
}

func TestExpandabilityBetweenAttempts(t *testing.T) {
	p := testPool(t, 1, 2)
	defer p.Close()
	id := preamble(1)
	finish := make(chan struct{})
	old := beginPoolRequest(t, p, id, netbase.Highest, true, func(ctx context.Context, _ *testutil.ConnectJob) (StreamSocket, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-finish:
			return nil, netbase.ERR_CONNECTION_CLOSED
		}
	})
	// The first allocation saw zero sockets. Using the last slot does
	// not change expandability until another allocation or a release.
	before, inUse := p.expandability(), p.socketsInUse()
	if before != uncapped || inUse != 1 {
		t.Fatalf("last slot changed expandability: %v, in use: %d", before, inUse)
	}
	if !old.CancelRequest(false) {
		t.Fatal("request not removed")
	}
	replacement := beginPoolRequest(t, p, id, netbase.Highest, true, newSocket)
	if !replacement.stalled {
		t.Fatal("cancellation discarded a job before the next allocation attempt")
	}
	during := p.expandability()
	if during != capped {
		t.Fatal("second attempt did not observe the cap")
	}
	close(finish)
	replacement.wait(t, netbase.ERR_CONNECTION_CLOSED)
	after := p.expandability()
	if after != uncapped {
		t.Fatal("failed job did not release the cap")
	}
	noPoolSockets(t, p)
}

func TestFlushWithError(t *testing.T) {
	p := testPool(t, 2, 1)
	defer p.Close()
	used := beginPoolRequest(t, p, preamble(1), netbase.Highest, true, newSocket)
	used.wait(t, nil)
	idle := used.Socket.(*poolSocket)
	idle.idle.Store(true)
	used.Reset()

	// One job for the second group and another request stalled on the
	// per-group limit. Simulate a dial returning a socket after cancellation.
	late := &poolSocket{}
	req := beginPoolRequest(t, p, preamble(2), netbase.Highest, true, func(ctx context.Context, _ *testutil.ConnectJob) (StreamSocket, error) {
		<-ctx.Done()
		return late, nil
	})
	queued := beginPoolRequest(t, p, preamble(2), netbase.Highest, true, newSocket)
	if !queued.stalled || p.expandability() != capped {
		t.Fatal("group did not stall at the cap")
	}
	p.Close()
	req.wait(t, net.ErrClosed)
	queued.wait(t, net.ErrClosed)
	req.jobs.Wait()
	if idle.closed.Load() != 1 || late.closed.Load() != 1 || req.Socket != nil || queued.Socket != nil {
		t.Fatal("socket was delivered or closed incorrectly during flush")
	}
	if len(p.pendingCallbackMap) != 0 || p.expandability() != uncapped {
		t.Fatal("flush left pending callbacks or a capped pool")
	}
	beginPoolRequest(t, p, preamble(3), netbase.Highest, true, newSocket).wait(t, net.ErrClosed)
	noPoolSockets(t, p)
}

func TestFlushCommitsInRequestOrder(t *testing.T) {
	p := testPool(t, 1, 1)
	defer p.Close()
	var jobs sync.WaitGroup
	var handles [24]ClientSocketHandle
	done := make(chan int, len(handles))
	connect := func(ctx context.Context, _ *testutil.ConnectJob) (StreamSocket, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	for i := range handles {
		i := i
		var rv error
		p.runner.Call(func() {
			rv = handles[i].Init(context.Background(), p, preamble(0), netbase.Highest, true, blockingConnect(connect).async(p, &jobs), func(err error) {
				if err != net.ErrClosed {
					t.Errorf("flush %d: %v", i, err)
				}
				if i > 0 && handles[i-1].pool != nil {
					t.Errorf("completion %d overtook %d", i, i-1)
				}
				done <- i
			})
		})
		if rv != netbase.ERR_IO_PENDING {
			t.Fatal(rv)
		}
	}
	p.Close()
	jobs.Wait()
	timeout := time.After(3 * time.Second)
	for i := range handles {
		select {
		case got := <-done:
			if got != i {
				t.Fatalf("callback %d, want %d", got, i)
			}
		case <-timeout:
			t.Fatal("blocked completion")
		}
	}
}

func TestFailedUnclaimedJobClosesSocket(t *testing.T) {
	p := testPool(t, 1, 1)
	defer p.Close()
	s := &poolSocket{}
	done := make(chan struct{})
	r := beginPoolRequest(t, p, preamble(1), netbase.Highest, true, func(ctx context.Context, _ *testutil.ConnectJob) (StreamSocket, error) {
		select {
		case <-done:
			return s, netbase.ERR_CONNECTION_CLOSED
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	if !r.CancelRequest(false) {
		t.Fatal("request no longer pending")
	}
	close(done)
	r.jobs.Wait()
	if s.closed.Load() != 1 {
		t.Fatal("failed connect job retained an unclaimed socket")
	}
	noPoolSockets(t, p)
}

func TestUnboundRequestReplacement(t *testing.T) {
	for _, limit := range []int{1, 2} {
		p := testPool(t, limit, 2)
		id := preamble(1)
		release := make(chan struct{})
		exited := make(chan struct{})
		old := beginPoolRequest(t, p, id, netbase.Highest, true, func(ctx context.Context, _ *testutil.ConnectJob) (StreamSocket, error) {
			defer close(exited)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				return nil, netbase.ERR_CONNECTION_CLOSED
			}
		})
		var stalled *poolRequest
		if limit == 1 {
			// An additional allocation attempt records kCapped. Canceling
			// the first request must then free a slot for this waiter.
			stalled = beginPoolRequest(t, p, preamble(2), netbase.Highest, true, newSocket)
			if !stalled.stalled {
				t.Fatal("unexpected second slot")
			}
		}
		if !old.CancelRequest(false) {
			t.Fatal("request not removed")
		}
		if stalled != nil {
			stalled.wait(t, nil)
			stalled.Reset()
		}
		replacement := beginPoolRequest(t, p, id, netbase.Highest, true, func(ctx context.Context, _ *testutil.ConnectJob) (StreamSocket, error) {
			if limit == 1 {
				return newSocket(ctx, nil)
			}
			<-ctx.Done()
			return nil, ctx.Err()
		})
		if limit == 1 {
			// At the cap even a normal Reset must cancel a surplus job.
			<-exited
			replacement.wait(t, nil)
			replacement.Reset()
		} else {
			close(release)
			replacement.wait(t, netbase.ERR_CONNECTION_CLOSED)
		}
		p.Close()
		select {
		case <-old.done:
			t.Error("superseded callback")
		default:
		}
		noPoolSockets(t, p)
	}
}

func TestCleanupErasesConsecutiveGroups(t *testing.T) {
	p := testPool(t, 16, 16)
	defer p.Close()
	var sockets [8]poolSocket
	var closed []*poolSocket
	for _, i := range []int{3, 1, 6, 4, 0, 7, 5, 2} {
		sockets[i].onClose = func(s *poolSocket) { closed = append(closed, s) }
		sockets[i].idle.Store(i == 2 || i == 5)
		p.addIdleSocket(&sockets[i], p.getOrCreateGroup(preamble(i)))
	}
	p.cleanupIdleSockets(false)
	if len(p.groupMap) != 2 || p.groupMap[0].id != preamble(2) || p.groupMap[1].id != preamble(5) || p.idleSocketCount != 2 || len(closed) != 6 {
		t.Fatalf("kept %d groups, %d sockets, retired %d", len(p.groupMap), p.idleSocketCount, len(closed))
	}
	for i, port := range []int{0, 1, 3, 4, 6, 7} {
		if closed[i] != &sockets[port] {
			t.Fatalf("group %d retired out of order", port)
		}
	}
	p.cleanupIdleSockets(true)
	noPoolSockets(t, p)
}

func TestAssignLastUsableIdleSocket(t *testing.T) {
	p := testPool(t, 16, 16)
	defer p.Close()
	g := p.getOrCreateGroup(preamble(0))
	var sockets [6]poolSocket
	var closed []*poolSocket
	for i := range sockets {
		sockets[i].onClose = func(s *poolSocket) { closed = append(closed, s) }
		sockets[i].idle.Store(i == 1 || i == 4)
		p.addIdleSocket(&sockets[i], g)
	}
	var last, first ClientSocketHandle
	if !p.assignIdleSocketToRequest(&Request{handle: &last}, g) || last.Socket != &sockets[4] {
		t.Fatal("last usable socket was lost when erasing the trailing entry")
	}
	if p.idleSocketCount != 1 || len(closed) != 4 {
		t.Fatalf("idle %d, retired %d", p.idleSocketCount, len(closed))
	}
	for i, index := range []int{0, 2, 3, 5} {
		if closed[i] != &sockets[index] {
			t.Fatalf("retired socket %d out of order", i)
		}
	}
	if !p.assignIdleSocketToRequest(&Request{handle: &first}, g) || first.Socket != &sockets[1] || p.idleSocketCount != 0 {
		t.Fatal("first usable socket was not retained")
	}
	p.releaseSocket(g, last.passSocket(), false)
	p.releaseSocket(g, first.passSocket(), false)
}

func TestJobAssignmentFollowsPendingPriorities(t *testing.T) {
	g := newGroup(GroupID{}, nil)
	low := &Request{priority: netbase.Low, respectLimits: true}
	tail := &Request{priority: netbase.Lowest, respectLimits: true}
	front := &Request{priority: netbase.MaximumPriority}
	a, b := new(ConnectJob), new(ConnectJob)
	g.addJob(a)
	g.insertUnboundRequest(low)
	g.insertUnboundRequest(tail)
	g.addJob(b)
	if low.job != a || tail.job != b || b.priority != tail.priority {
		t.Fatal("the waiting request did not receive the new job")
	}
	g.insertUnboundRequest(front)
	if front.job != b || b.priority != front.priority || tail.job != nil || low.job != a {
		t.Fatal("the highest priority request did not take the last assigned job")
	}
	// A finishes first, so the front request gets its socket even though
	// it held B. Removing A must assign B to low and leave tail waiting.
	if g.popNextUnboundRequest() != front || front.job != nil || tail.job != b {
		t.Fatal("the released job did not go to the first unassigned request")
	}
	g.removeUnboundJob(a)
	if low.job != b || b.priority != low.priority || tail.job != nil {
		t.Fatal("completion did not transfer the remaining job")
	}
	c := new(ConnectJob)
	g.addJob(c)
	if g.popNextUnboundRequest() != low || g.popNextUnboundRequest() != tail {
		t.Fatal("wrong dequeue order")
	}
	g.insertUnboundRequest(front)
	if front.job != b || g.unassignedJobs.Len() != 1 || g.unassignedJobs.Front().Value.(*ConnectJob) != c {
		t.Fatal("the first spare job was not assigned")
	}
	g.removeUnboundJob(b)
	if front.job != c || c.priority != front.priority || g.unassignedJobs.Len() != 0 {
		t.Fatal("did not replace the removed job")
	}
	g.popNextUnboundRequest()
	g.removeUnboundJob(c)
	if !g.isEmpty() || g.unassignedJobs.Len() != 0 {
		t.Fatal("group was not drained")
	}
}
