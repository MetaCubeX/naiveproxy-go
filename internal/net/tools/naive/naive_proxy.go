// Copyright 2018 The Chromium Authors. All rights reserved.
// Copyright 2018 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/tools/naive/naive_proxy.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package naive manages proxy partitions, preambles, padding and relaying.
package naive

import (
	"context"
	"sort"
	"sync"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

const idleCheckPeriod = time.Minute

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

	nextID         uint32
	nextState      proxyState
	tunnels        []tunnel
	connectionByID map[uint32]*connection

	ctx          context.Context
	cancel       context.CancelFunc
	now          func() time.Time
	nullTicks    time.Time
	acceptReady  chan struct{}
	accepted     *dialRequest
	cleanupTimer chromium.RepeatingTimer
	once         sync.Once
}

func newNaiveProxy(config Config, requestContext urlRequestContext) *Proxy {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Proxy{
		concurrency:       config.insecureConcurrency,
		tunnelTimeout:     time.Duration(config.tunnelTimeout) * time.Second,
		idleTimeout:       time.Duration(config.idleTimeout) * time.Second,
		urlRequestContext: requestContext,
		nextState:         proxyAccept,
		connectionByID:    make(map[uint32]*connection),
		ctx:               ctx,
		cancel:            cancel,
		now:               chromium.TimeTicksNow,
		nullTicks:         chromium.NullTimeTicks(),
		acceptReady:       make(chan struct{}, 1),
	}
	if !p.session.Chain.IsDirect() {
		p.lastProxyServer = p.session.Chain.Last()
	}
	p.session.Runner.PostTask(func() { p.onIOComplete(nil) })
	p.cleanupTimer.Start(p.session.Runner, idleCheckPeriod, func() { p.cleanUpIdleConnections(p.now()) })
	return p
}

func (p *Proxy) destroyTunnels() {
	// Destroy the vector's elements in reverse order.
	for i := len(p.tunnels) - 1; i >= 0; i-- {
		if g := p.tunnels[i].urlGetter; g != nil {
			g.reset(true)
		}
	}
	p.tunnels = nil
}

func (p *Proxy) onIOComplete(result error) {
	if rv := p.doLoop(result); rv != base.ERR_IO_PENDING {
		p.session.Runner.PostTask(func() { p.onIOComplete(nil) })
	}
}

func (p *Proxy) doLoop(lastIOResult error) error {
	rv := lastIOResult
	for {
		state := p.nextState
		p.nextState = proxyNone
		switch state {
		case proxyAccept:
			rv = p.doAccept()
		case proxyAcceptComplete:
			rv = p.doAcceptComplete(rv)
		case proxyPreamble:
			rv = p.doPreamble()
		case proxyPreambleComplete:
			rv = p.doPreambleComplete(rv)
		case proxyConnect:
			rv = p.doConnect()
		default:
			panic("invalid NaiveProxy state")
		}
		if rv == base.ERR_IO_PENDING || p.nextState == proxyNone {
			return rv
		}
	}
}

// DialContext supplies one endpoint for each outstanding Accept.
func (p *Proxy) doAccept() error {
	p.nextState = proxyAcceptComplete
	p.acceptReady <- struct{}{}
	return base.ERR_IO_PENDING
}

func (p *Proxy) doAcceptComplete(result error) error {
	if result != nil {
		p.nextState = proxyAccept
		p.accepted.complete(result)
		p.accepted = nil
		return nil
	}

	// A wrapped 32-bit ID must not replace a live Go connection.
	for p.connectionByID[p.nextID] != nil {
		p.nextID++
	}
	index := int(p.nextID % uint32(p.concurrency))
	// IDs advance in order. Grow the vector on first use so a large
	// concurrency setting does not allocate unused partitions.
	if index == len(p.tunnels) {
		p.tunnels = append(p.tunnels, tunnel{nak: base.CreateTransient()})
	}
	t := &p.tunnels[index]
	now := p.now()
	if p.isSessionCapable() {
		if t.deadline.IsZero() {
			t.deadline = now.Add(p.tunnelTimeout)
			p.nextState = proxyPreamble
		} else if now.After(t.deadline) {
			t.nak = base.CreateTransient()
			t.deadline = now.Add(p.tunnelTimeout)
			old := t.urlGetter
			t.urlGetter = nil
			old.reset(false)
			p.nextState = proxyPreamble
		} else {
			t.urlGetter.startOne()
			p.nextState = proxyConnect
		}
	} else {
		p.nextState = proxyConnect
	}
	return nil
}

func (p *Proxy) doPreamble() error {
	t := &p.tunnels[p.nextID%uint32(p.concurrency)]
	getter := newPreambleGetter(p.ctx, p.session, t.nak, p.delegate)
	t.urlGetter = getter
	p.nextState = proxyPreambleComplete
	return getter.start(p.onIOComplete, 0)
}

func (p *Proxy) doPreambleComplete(result error) error {
	// The upstream warning does not stop the subsequent CONNECT. doConnect
	// checks the caller's cancellation separately.
	p.nextState = proxyConnect
	return nil
}

func (p *Proxy) doConnect() error {
	p.nextState = proxyAccept
	d := p.accepted
	p.accepted = nil
	if err := p.dialError(d.ctx); err != nil {
		d.complete(err)
		return nil
	}

	t := &p.tunnels[p.nextID%uint32(p.concurrency)]
	conn := newConnection(p.nextID, p, t.nak)
	conn.dial, d.conn = d, conn
	p.connectionByID[conn.id] = conn
	p.nextID++

	result := conn.connect(p.onConnectComplete)
	if result == base.ERR_IO_PENDING {
		// A pending CONNECT does not prevent the next Accept.
		return nil
	}
	p.handleConnectResult(conn, result)
	return nil
}

func (p *Proxy) onConnectComplete(conn *connection, result error) {
	// A wrapped ID can already belong to another connection.
	if p.findConnection(conn.id) != conn {
		return
	}
	p.handleConnectResult(conn, result)
}

func (p *Proxy) handleConnectResult(conn *connection, result error) {
	d := conn.dial
	conn.dial = nil
	if err := p.dialError(d.ctx); err != nil {
		result = err
	}
	if result != nil {
		p.closeConnection(conn, result)
		conn.disconnect(result)
		d.complete(result)
		return
	}
	p.doRun(conn)
	d.complete(nil)
}

func (p *Proxy) doRun(conn *connection) {
	result := conn.run(p.onRunComplete)
	if result == base.ERR_IO_PENDING {
		return
	}
	p.handleRunResult(conn, result)
}

func (p *Proxy) onRunComplete(conn *connection, result error) {
	current := p.findConnection(conn.id)
	if current != conn {
		return
	}
	p.handleRunResult(current, result)
}

func (p *Proxy) handleRunResult(conn *connection, result error) {
	p.closeConnection(conn, result)
}

// DeleteSoon defers the handle's destructor. Releasing the pool slot can
// start a waiting job and must not reenter the current callback.
func (p *Proxy) closeConnection(conn *connection, _ error) {
	if p.connectionByID[conn.id] != conn {
		return
	}
	p.session.Runner.PostTask(conn.serverSocketHandle.Reset)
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
	for id, conn := range p.connectionByID {
		idle := now.Sub(conn.getLastWriteTime())
		idleTimeout := p.idleTimeout
		t := &p.tunnels[id%uint32(p.concurrency)]
		if !t.deadline.IsZero() && (conn.networkAnonymizationKey() != t.nak || now.After(t.deadline)) {
			idleTimeout = p.idleTimeout / 10
		}
		if idle > idleTimeout {
			idleConns = append(idleConns, conn)
		}
	}

	// connection_by_id_ is a std::map. Only disconnections need its order.
	sort.Slice(idleConns, func(i, j int) bool { return idleConns[i].id < idleConns[j].id })
	for _, conn := range idleConns {
		p.disconnect(conn, base.ERR_TIMED_OUT)
		p.closeConnection(conn, base.ERR_TIMED_OUT)
	}

	// A retained preamble handle can outlive its Go stream. Release
	// disconnected streams before sweeping the session's idle sockets.
	for _, t := range p.tunnels {
		if t.urlGetter != nil {
			t.urlGetter.releaseClosedStreams()
		}
	}
	p.session.CloseIdleConnections()
}
