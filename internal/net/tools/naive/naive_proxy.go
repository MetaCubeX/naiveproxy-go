// Copyright 2018 The Chromium Authors. All rights reserved.
// Copyright 2018 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/tools/naive/naive_proxy.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package naive manages proxy partitions, preambles, padding and relaying.
package naive

import (
	"context"
	"net"
	"sort"
	"sync"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

const idleCheckPeriod = time.Minute

// DialContext supplies the accepted endpoint. Each call enters DoLoop at
// kAccept and hands control to its own connection at kConnect.
type proxyState uint8

const (
	proxyAccept proxyState = iota
	proxyAcceptComplete
	proxyPreamble
	proxyPreambleComplete
	proxyConnect
	proxyNone
)

type tunnel struct {
	nak       base.NetworkAnonymizationKey
	deadline  time.Time
	urlGetter *preambleGetter
}

type Proxy struct {
	concurrency     int
	tunnelTimeout   time.Duration
	idleTimeout     time.Duration
	lastProxyServer base.ProxyServer
	urlRequestContext

	mu             sync.Mutex
	nextID         uint32
	nextState      proxyState
	tunnels        map[int]*tunnel
	connectionByID map[uint32]*connection

	ctx       context.Context
	cancel    context.CancelFunc
	now       func() time.Time
	nullTicks time.Time
	accepting chan struct{}
	once      sync.Once
	wg        sync.WaitGroup
}

func newNaiveProxy(config Config, requestContext urlRequestContext) *Proxy {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Proxy{
		concurrency:       config.insecureConcurrency,
		tunnelTimeout:     time.Duration(config.tunnelTimeout) * time.Second,
		idleTimeout:       time.Duration(config.idleTimeout) * time.Second,
		urlRequestContext: requestContext,
		nextState:         proxyAccept,
		tunnels:           make(map[int]*tunnel),
		connectionByID:    make(map[uint32]*connection),
		ctx:               ctx,
		cancel:            cancel,
		now:               chromium.TimeTicksNow,
		nullTicks:         chromium.NullTimeTicks(),
		accepting:         make(chan struct{}, 1),
	}
	if !p.session.Chain.IsDirect() {
		p.lastProxyServer = p.session.Chain.Last()
	}
	p.wg.Add(1)
	go p.cleanupLoop()
	return p
}

func (p *Proxy) destroyTunnels() {
	// The upstream vector is destroyed from the end. Only materialized
	// slots exist here, even if the configured concurrency is very large.
	indices := make([]int, 0, len(p.tunnels))
	for i := range p.tunnels {
		indices = append(indices, i)
	}
	sort.Ints(indices)
	for i := len(indices) - 1; i >= 0; i-- {
		if g := p.tunnels[indices[i]].urlGetter; g != nil {
			g.close()
		}
	}
	p.tunnels = nil
}

func (p *Proxy) doLoop(ctx context.Context, cancel context.CancelFunc, endpoint url.SchemeHostPort, callback func(error)) (*connection, error) {
	var rv error
	for {
		state := p.nextState
		p.nextState = proxyNone
		switch state {
		case proxyAccept:
			rv = p.doAccept(ctx)
		case proxyAcceptComplete:
			rv = p.doAcceptComplete(ctx, rv)
			if rv != nil {
				return nil, rv
			}
		case proxyPreamble:
			rv = p.doPreamble(ctx)
		case proxyPreambleComplete:
			rv = p.doPreambleComplete(rv)
		case proxyConnect:
			return p.doConnect(ctx, cancel, endpoint, callback)
		default:
			return nil, base.ERR_UNEXPECTED
		}
	}
}

// DialContext provides the accepted endpoint. Cancellation while
// waiting for the accept sequence must not consume a tunnel slot.
func (p *Proxy) doAccept(ctx context.Context) error {
	p.nextState = proxyAcceptComplete
	return ctx.Err()
}

func (p *Proxy) doAcceptComplete(ctx context.Context, result error) error {
	if result != nil {
		p.nextState = proxyAccept
		return result
	}

	p.mu.Lock()
	// A wrapped 32-bit ID must not replace a live Go connection.
	for p.connectionByID[p.nextID] != nil {
		p.nextID++
	}
	index := int(p.nextID % uint32(p.concurrency))
	t := p.tunnels[index]
	// Materialize each slot on first use. Only the accept loop rotates it.
	if t == nil {
		t = &tunnel{nak: base.CreateTransient()}
		p.tunnels[index] = t
	}
	now := p.now()
	if p.isSessionCapable() {
		if t.deadline.IsZero() {
			t.deadline = now.Add(p.tunnelTimeout)
			p.mu.Unlock()
			p.nextState = proxyPreamble
		} else if now.After(t.deadline) {
			t.nak = base.CreateTransient()
			t.deadline = now.Add(p.tunnelTimeout)
			old := t.urlGetter
			t.urlGetter = nil
			p.mu.Unlock()
			old.retire()
			p.nextState = proxyPreamble
		} else {
			p.mu.Unlock()
			t.urlGetter.startOne(ctx)
			p.nextState = proxyConnect
		}
	} else {
		p.mu.Unlock()
		p.nextState = proxyConnect
	}
	return nil
}

func (p *Proxy) doPreamble(ctx context.Context) error {
	t := p.tunnels[int(p.nextID%uint32(p.concurrency))]
	getter := newPreambleGetter(p.ctx, p.session, t.nak, p.delegate)
	p.mu.Lock()
	t.urlGetter = getter
	p.mu.Unlock()
	p.nextState = proxyPreambleComplete
	return getter.submit(ctx, 0, true)
}

func (p *Proxy) doPreambleComplete(result error) error {
	// The upstream warning does not stop the subsequent CONNECT. doConnect
	// checks the caller's cancellation separately.
	p.nextState = proxyConnect
	return nil
}

func (p *Proxy) doConnect(ctx context.Context, cancel context.CancelFunc, endpoint url.SchemeHostPort, callback func(error)) (*connection, error) {
	p.nextState = proxyAccept
	p.mu.Lock()
	if err := p.dialError(ctx); err != nil {
		p.mu.Unlock()
		return nil, err
	}
	t := p.tunnels[int(p.nextID%uint32(p.concurrency))]
	conn := newConnection(p.nextID, p, t.nak)
	conn.connectCancel = cancel
	p.connectionByID[conn.id] = conn
	p.nextID++
	p.wg.Add(1)
	p.mu.Unlock()

	// Submit this request before accepting the next one. A pending
	// Connect resumes from its pool callback, outside the accept slot.
	result := conn.connect(ctx, endpoint, callback)
	return conn, result
}

// The dialer holds p.mu across lookup and completion. A wrapped ID may
// already identify a new connection when a canceled CONNECT finishes.
func (p *Proxy) onConnectComplete(conn *connection, result error) error {
	current := p.findConnection(conn.id)
	if current != conn {
		if result == nil {
			return net.ErrClosed
		}
		return result
	}
	return p.handleConnectResult(current, result)
}

func (p *Proxy) handleConnectResult(conn *connection, result error) error {
	if result != nil {
		p.closeConnection(conn, result)
		return result
	}
	p.doRun(conn)
	return nil
}

// Run always starts two pending Pulls. There is no synchronous early
// read from an accepted SOCKS socket in the outbound API.
func (p *Proxy) doRun(conn *connection) {
	conn.connectCancel = nil
	conn.run(p.onRunComplete)
}

func (p *Proxy) onRunComplete(conn *connection, result error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	current := p.findConnection(conn.id)
	if current != conn {
		return
	}
	p.handleRunResult(current, result)
}

func (p *Proxy) handleRunResult(conn *connection, result error) {
	p.closeConnection(conn, result)
}

// Called under p.mu. DeleteSoon releases the socket after removing its
// connection. The Go caller does that outside the lock in finishOnce.
func (p *Proxy) closeConnection(conn *connection, _ error) {
	if p.connectionByID[conn.id] != conn {
		return
	}
	delete(p.connectionByID, conn.id)
}

func (p *Proxy) findConnection(id uint32) *connection {
	return p.connectionByID[id]
}

func (p *Proxy) isSessionCapable() bool {
	if p.session.Chain.IsDirect() {
		return false
	}
	return p.lastProxyServer.IsSecureHTTPLike()
}

func (p *Proxy) cleanUpIdleConnections(now time.Time) {
	var idleConns []*connection
	p.mu.Lock()
	for id, conn := range p.connectionByID {
		idle := now.Sub(conn.getLastWriteTime())
		idleTimeout := p.idleTimeout
		t := p.tunnels[int(id%uint32(p.concurrency))]
		if t != nil && !t.deadline.IsZero() && (conn.networkAnonymizationKey() != t.nak || now.After(t.deadline)) {
			idleTimeout = p.idleTimeout / 10
		}
		if idle > idleTimeout {
			conn.timedOut = true
			idleConns = append(idleConns, conn)
		}
	}
	p.mu.Unlock()

	// connection_by_id_ is a std::map. Only disconnections need its order.
	sort.Slice(idleConns, func(i, j int) bool { return idleConns[i].id < idleConns[j].id })
	for _, conn := range idleConns {
		conn.disconnectIdle()
		// A pending Connect has no Run callback to remove it.
		p.mu.Lock()
		p.closeConnection(conn, base.ERR_TIMED_OUT)
		p.mu.Unlock()
	}
	p.closeIdleConnections()
}
