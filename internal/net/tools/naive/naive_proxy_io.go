// Copyright 2018 The Chromium Authors. All rights reserved.
// Copyright 2018 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go dial, shutdown and timer bindings for net/tools/naive/naive_proxy.cc.

package naive

import (
	"context"
	"net"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// DialContext replaces the local listener and its SOCKS handshake. Keep
// the caller's cancellation separate from shutdown of the entire proxy.
func (p *Proxy) DialContext(ctx context.Context, endpoint url.SchemeHostPort) (net.Conn, error) {
	p.mu.Lock()
	if p.ctx.Err() != nil {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	p.wg.Add(1)
	p.mu.Unlock()
	defer p.wg.Done()

	dial, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-dial.Done():
		case <-p.ctx.Done():
			cancel()
		}
	}()
	defer func() { cancel(); <-done }()

	// Keep the Accept slot through DoConnect. Only a pending Connect
	// allows the next Accept to run before HandleConnectResult.
	select {
	case <-dial.Done():
		return nil, p.dialError(ctx)
	case p.accepting <- struct{}{}:
	}
	ready := make(chan error, 1)
	conn, rv := p.doLoop(dial, cancel, endpoint, func(result error) { ready <- result })
	pending := conn != nil && rv == base.ERR_IO_PENDING
	if pending {
		<-p.accepting
		rv = conn.waitForConnect(dial, ready)
	} else {
		defer func() { <-p.accepting }()
		if conn == nil {
			if p.ctx.Err() != nil {
				return nil, net.ErrClosed
			}
			return nil, rv
		}
	}
	return p.finishDial(ctx, conn, rv, pending)
}

// Keep the native synchronous path separate from OnConnectComplete.
// A canceled Go waiter still owns its socket until the callback returns.
func (p *Proxy) finishDial(ctx context.Context, conn *connection, result error, pending bool) (net.Conn, error) {
	p.mu.Lock()
	if err := p.dialError(ctx); err != nil {
		result = err
	} else if conn.timedOut {
		result = base.ERR_TIMED_OUT
	}
	if pending {
		result = p.onConnectComplete(conn, result)
	} else {
		result = p.handleConnectResult(conn, result)
	}
	p.mu.Unlock()
	if result != nil {
		_ = conn.disconnect(result)
		return nil, result
	}
	return conn, nil
}

func (p *Proxy) dialError(ctx context.Context) error {
	if p.ctx.Err() != nil {
		return net.ErrClosed
	}
	return ctx.Err()
}

func (p *Proxy) cleanupLoop() {
	defer p.wg.Done()
	ticker := time.NewTicker(idleCheckPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-ticker.C:
			p.cleanUpIdleConnections(p.now())
		}
	}
}

// cleanUpIdleConnections marks all expired connections under proxy.mu.
// A pending CONNECT owns its socket until the completion callback runs.
// Cancel it now. The owner removes the ID immediately, even if the
// callback has already taken the handle and must finish releasing it.
func (c *connection) disconnectIdle() {
	c.proxy.mu.Lock()
	cancel := c.connectCancel
	c.proxy.mu.Unlock()
	if cancel != nil {
		cancel()
		return
	}
	_ = c.abort(base.ERR_TIMED_OUT)
}

// HttpNetworkSession::CloseIdleConnections covers all partition keys.
// Take a snapshot so that closing transports cannot block a new dial.
func (p *Proxy) closeIdleConnections() {
	p.mu.Lock()
	getters := make([]*preambleGetter, 0, len(p.tunnels))
	for _, t := range p.tunnels {
		if t.urlGetter != nil {
			getters = append(getters, t.urlGetter)
		}
	}
	p.mu.Unlock()
	for _, g := range getters {
		g.releaseClosedStreams()
	}
	p.session.CloseIdleConnections()
}

func (p *Proxy) Close() {
	p.once.Do(func() {
		p.mu.Lock()
		p.cancel()
		connections := make([]*connection, 0, len(p.connectionByID))
		for _, conn := range p.connectionByID {
			if conn.connectCancel == nil {
				connections = append(connections, conn)
			}
		}
		p.mu.Unlock()
		for _, conn := range connections {
			_ = conn.abort(net.ErrClosed)
		}
		p.wg.Wait()
		p.destroyTunnels()
		p.session.Close()
	})
}
