// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/tcp_connect_job_connector.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"net"
	"net/netip"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type connectorState uint8

const (
	connectorNone connectorState = iota
	waitForIPEndPoint
	obtainIPEndPoint
	tcpConnect
	tcpConnectComplete
	_ // kWaitForCryptoReady: the resolver supplies a final result.
	verifyIPEndPointUsable
	connectorDone
)

type tcpConnector struct {
	parent          *tcpConnectJob
	currentAddress  netip.AddrPort
	nextState       connectorState
	transportSocket net.Conn
}

func (c *tcpConnector) isDone() bool { return c.nextState == connectorDone }

func (c *tcpConnector) tryAdvanceState() error {
	if c.nextState == waitForIPEndPoint {
		c.nextState = obtainIPEndPoint
	} else {
		return base.ERR_IO_PENDING
	}
	return c.doLoop(nil)
}

func (c *tcpConnector) getLoadState() base.LoadState {
	switch c.nextState {
	case waitForIPEndPoint, obtainIPEndPoint, verifyIPEndPointUsable:
		return base.LoadStateResolvingHost
	case tcpConnect, tcpConnectComplete, connectorDone:
		return base.LoadStateConnecting
	default:
		panic("invalid TCP connector state")
	}
}

func (c *tcpConnector) passSocket() net.Conn {
	socket := c.transportSocket
	c.transportSocket = nil
	return socket
}

func (c *tcpConnector) onIOComplete(result error) {
	rv := c.doLoop(result)
	if rv != base.ERR_IO_PENDING {
		c.parent.onConnectorComplete(rv, c)
	}
}

func (c *tcpConnector) doLoop(result error) error {
	rv := result
	for {
		state := c.nextState
		c.nextState = connectorNone
		switch state {
		case obtainIPEndPoint:
			rv = c.doObtainIPEndPoint()
		case tcpConnect:
			rv = c.doTCPConnect()
		case tcpConnectComplete:
			rv = c.doTCPConnectComplete(rv)
		case verifyIPEndPointUsable:
			rv = c.doVerifyIPEndPointUsable()
		default:
			panic("invalid TCP connector state")
		}
		if rv == base.ERR_IO_PENDING || c.nextState == connectorDone {
			return rv
		}
	}
}

func (c *tcpConnector) doObtainIPEndPoint() error {
	endpoint, err := c.parent.getNextIPEndPoint()
	if err != nil {
		if err == base.ERR_IO_PENDING {
			c.nextState = waitForIPEndPoint
			return base.ERR_IO_PENDING
		}
		c.onDone()
		return err
	}
	c.currentAddress = endpoint
	c.nextState = tcpConnect
	return nil
}

func (c *tcpConnector) doTCPConnect() error {
	c.nextState = tcpConnectComplete
	c.parent.state.set(c.parent.getLoadState(), c.parent.hasEstablishedConnection)
	j, ctx, address := c.parent, c.parent.Context, c.currentAddress
	go func() {
		conn, err := j.network.Dial(ctx, "tcp", address)
		if !j.Runner.PostTask(func() {
			if j.Delegate == nil {
				// The host may deliver a socket after OnTimeout.
				if conn != nil {
					base.CloseHost(j.Runner, conn, nil)
				}
				return
			}
			c.transportSocket = conn
			if err == base.ERR_IO_PENDING {
				err = base.ERR_UNEXPECTED
			}
			c.onIOComplete(err)
		}) && conn != nil {
			// The sequence has shut down. This is the dial worker.
			_ = conn.Close()
		}
	}()
	return base.ERR_IO_PENDING
}

func (c *tcpConnector) doTCPConnectComplete(result error) error {
	if result != nil {
		return c.onEndpointFailed(result)
	}
	c.parent.hasEstablishedConnection = true
	c.nextState = verifyIPEndPointUsable
	c.parent.state.set(c.parent.getLoadState(), c.parent.hasEstablishedConnection)
	return nil
}

func (c *tcpConnector) doVerifyIPEndPointUsable() error {
	// FindServiceEndpoint searches one immutable, crypto-ready endpoint.
	if c.parent.endpoint.AddrPort != c.currentAddress {
		return c.onEndpointFailed(base.ERR_NAME_NOT_RESOLVED)
	}
	c.onDone()
	return nil
}

func (c *tcpConnector) onEndpointFailed(err error) error {
	if err != base.ERR_NAME_NOT_RESOLVED {
		c.parent.lastAttempt = err
	}
	if c.transportSocket != nil {
		base.CloseHost(c.parent.Runner, c.transportSocket, nil)
		c.transportSocket = nil
	}
	c.currentAddress = netip.AddrPort{}
	if err == base.ERR_NETWORK_IO_SUSPENDED {
		c.onDone()
		return err
	}
	c.nextState = obtainIPEndPoint
	return nil
}

func (c *tcpConnector) onDone() { c.nextState = connectorDone }
