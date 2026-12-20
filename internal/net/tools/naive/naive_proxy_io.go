// Copyright 2018 The Chromium Authors. All rights reserved.
// Copyright 2018 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go dial and shutdown bindings for net/tools/naive/naive_proxy.cc.

package naive

import (
	"context"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// dialRequest binds the host's blocking DialContext to one Accept and
// Connect. Only the network sequence touches it after submission.
type dialRequest struct {
	ctx      context.Context
	endpoint url.SchemeHostPort
	conn     *connection
	callback func(error)
}

func (d *dialRequest) complete(rv error) {
	done := d.callback
	d.callback = nil
	done(rv)
}

// DialContext supplies the peer in place of Accept. Waiting callers do
// not enter the protocol sequence until the previous socket has moved to
// DoConnect. A pending CONNECT no longer owns the accept slot.
func (p *Proxy) DialContext(ctx context.Context, endpoint url.SchemeHostPort) (net.Conn, error) {
	select {
	case <-ctx.Done():
		return nil, p.dialError(ctx)
	case <-p.ctx.Done():
		return nil, net.ErrClosed
	case <-p.acceptReady:
	}

	ready := make(chan error, 1)
	d := &dialRequest{ctx: ctx, endpoint: endpoint, callback: func(rv error) { ready <- rv }}
	if !p.session.Runner.PostTask(func() {
		p.accepted = d
		p.onIOComplete(p.dialError(ctx))
	}) {
		return nil, net.ErrClosed
	}
	var err error
	select {
	case err = <-ready:
	case <-ctx.Done():
		p.session.Runner.PostTask(func() { p.cancelDial(d, ctx.Err()) })
		err = <-ready
	}
	if err != nil {
		return nil, err
	}
	return d.conn, nil
}

func (p *Proxy) cancelDial(d *dialRequest, err error) {
	if d.callback == nil {
		return
	}
	if p.accepted == d {
		getter := p.tunnels[int(p.nextID%uint32(p.concurrency))].urlGetter
		getter.cancelJob(getter.requests[0], true)
		p.onIOComplete(err)
		return
	}
	d.conn.serverSocketHandle.CancelRequest(true)
	p.onConnectComplete(d.conn, err)
}

func (p *Proxy) dialError(ctx context.Context) error {
	if p.ctx.Err() != nil {
		return net.ErrClosed
	}
	return ctx.Err()
}

func (c *connection) disconnectIdle() {
	if c.dial != nil {
		c.proxy.cancelDial(c.dial, base.ERR_TIMED_OUT)
		return
	}
	c.disconnect(base.ERR_TIMED_OUT)
}

// HttpNetworkSession::CloseIdleConnections covers all partition keys.
func (p *Proxy) closeIdleConnections() {
	for _, t := range p.tunnels {
		if t.urlGetter != nil {
			t.urlGetter.releaseClosedStreams()
		}
	}
	p.session.CloseIdleConnections()
}

func (p *Proxy) Close() {
	p.once.Do(func() {
		p.session.Runner.Call(func() {
			p.cancel()
			p.cleanupTimer.Stop()
			if d := p.accepted; d != nil {
				p.cancelDial(d, net.ErrClosed)
			}
			for _, c := range p.connectionByID {
				if c.dial != nil {
					p.cancelDial(c.dial, net.ErrClosed)
				} else {
					c.disconnect(net.ErrClosed)
				}
			}
			p.destroyTunnels()
		})
		p.session.Close()
	})
}
