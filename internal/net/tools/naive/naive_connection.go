// Copyright 2018 The Chromium Authors. All rights reserved.
// Copyright 2018 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/tools/naive/naive_connection.cc in NaiveProxy v154.0.8037.49-5.

package naive

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
	"github.com/metacubex/naiveproxy-go/internal/net/http2"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type connectionState uint8

const (
	_ connectionState = iota // STATE_CONNECT_CLIENT
	_                        // STATE_CONNECT_CLIENT_COMPLETE
	connectServer
	connectServerComplete
	connectNone
)

// NaiveConnection owns both endpoints from DoConnect until Disconnect.
// connectCancel and timedOut are protected by proxy.mu.
type connection struct {
	id            uint32
	proxy         *Proxy
	nak           base.NetworkAnonymizationKey
	connectCancel context.CancelFunc
	timedOut      bool

	nextState       connectionState
	connectCallback func(error)
	runCallback     func(*connection, error)
	*clientSocket
	serverSocketHandle http.ClientSocketHandle
	server             *paddingSocket

	errors [numDirections]error // accessed only by the terminal callback in finishOnce
	// Each Pull owns its source budget and the opposite socket's
	// write buffer until OnPushComplete finishes.
	writeBuffers               [numDirections]base.DrainableIOBuffer
	bytesPassedWithoutYielding [numDirections]int
	yieldAfterTime             [numDirections]time.Time

	fullDuplex    bool
	lastWriteTime [numDirections]atomic.Int64
	createdAt     time.Time

	workers      sync.WaitGroup
	closeOnce    sync.Once
	disconnected atomic.Bool
}

func newConnection(id uint32, proxy *Proxy, nak base.NetworkAnonymizationKey) *connection {
	return &connection{
		id:           id,
		proxy:        proxy,
		nak:          nak,
		nextState:    connectNone,
		clientSocket: newClientSocket(),
		createdAt:    proxy.now(),
	}
}

// DialContext has already supplied a connected application endpoint and its
// destination. The application cannot issue an early write before it returns.
func (c *connection) connect(ctx context.Context, endpoint url.SchemeHostPort, callback func(error)) error {
	if c.fullDuplex {
		return nil
	}
	c.nextState = connectServer
	// The pool may post completion before its caller returns. Install the
	// callback before submission and discard it on synchronous completion.
	c.connectCallback = callback
	rv := c.doLoop(ctx, endpoint, nil)
	if rv != base.ERR_IO_PENDING {
		c.connectCallback = nil
	}
	return rv
}

func (c *connection) disconnect(reason error) (err error) {
	c.finishOnce(func() {
		c.fullDuplex = false
		if c.serverSocketHandle.Socket != nil {
			err = c.serverSocketHandle.Socket.Close()
		}
		c.clientSocket.disconnect(reason)
		c.nextState = connectNone
		c.onBothDisconnected()
		c.connectCallback = nil
	})
	return err
}

func (c *connection) doCallback(result error) {
	callback := c.connectCallback
	c.connectCallback = nil
	callback(result)
}

func (c *connection) onIOComplete(ctx context.Context, endpoint url.SchemeHostPort, result error) {
	if c.nextState == connectNone {
		return
	}
	rv := c.doLoop(ctx, endpoint, result)
	if rv != base.ERR_IO_PENDING {
		c.doCallback(rv)
	}
}

func (c *connection) doLoop(ctx context.Context, endpoint url.SchemeHostPort, lastIOResult error) error {
	rv := lastIOResult
	for {
		state := c.nextState
		c.nextState = connectNone
		switch state {
		case connectServer:
			rv = c.doConnectServer(ctx, endpoint)
		case connectServerComplete:
			rv = c.doConnectServerComplete(rv)
		default:
			rv = base.ERR_UNEXPECTED
		}
		if rv == base.ERR_IO_PENDING || c.nextState == connectNone {
			return rv
		}
	}
}

// RequestEndpoint is the origin step of DoConnectServer. The Go caller
// supplies the HostPortPair in place of the listener. Validate it before
// starting the proxy so a bad address cannot trigger preamble traffic.
func RequestEndpoint(origin base.HostPortPair) (url.SchemeHostPort, error) {
	host, _ := base.CanonicalizeHost(origin.HostForURL())
	endpoint := url.NewSchemeHostPort("http", host, origin.Port, url.AlreadyCanonicalized)
	if !endpoint.IsValid() {
		return url.SchemeHostPort{}, base.ERR_ADDRESS_INVALID
	}
	return endpoint, nil
}

func (c *connection) doConnectServer(ctx context.Context, endpoint url.SchemeHostPort) error {
	c.nextState = connectServerComplete
	return c.proxy.session.InitSocketHandleForHTTPRequest(ctx, endpoint,
		socket.LoadIgnoreLimits, spdy.MaximumPriority, c.nak, &c.serverSocketHandle, nil,
		func(rv error) { c.onIOComplete(ctx, endpoint, rv) })
}

func (c *connection) doConnectServerComplete(result error) error {
	if result != nil {
		return result
	}
	serverPaddingType, ok := c.getServerPaddingType()
	if !ok {
		return base.ERR_INVALID_RESPONSE
	}
	c.server = newPaddingSocket(c.serverSocketHandle.Conn(), serverPaddingType, serverSide)
	c.fullDuplex = true
	c.nextState = connectNone
	return nil
}

// Run starts one Pull in each direction. The host supplies the endpoint
// at DialContext, so no local payload is available before this point.
func (c *connection) run(callback func(*connection, error)) {
	c.runCallback = callback
	c.workers.Add(2)
	c.proxy.wg.Add(2)
	c.bytesPassedWithoutYielding[clientSide] = 0
	c.bytesPassedWithoutYielding[serverSide] = 0
	c.yieldAfterTime[clientSide] = c.proxy.now().Add(http2.YieldAfterDuration)
	c.yieldAfterTime[serverSide] = c.yieldAfterTime[clientSide]

	go c.relay(clientSide, serverSide)
	go c.relay(serverSide, clientSide)
}

// A blocking Read resumes here. The next iteration replaces the Pull
// dispatched by OnPushComplete once the last short write has drained.
func (c *connection) pull(from, to direction, readBuffer *relayBuffer) error {
	for !c.disconnected.Load() {
		var result int
		var err error
		if from == clientSide {
			readBuffer, result, err = c.clientSocket.pull()
			if readBuffer == nil && err == nil {
				// The Go application requested a half-close.
				return c.server.CloseWrite()
			}
		} else {
			result, err = c.server.Read(readBuffer[:])
		}
		if result == 0 && err == nil {
			// A Go Reader can make no progress without signaling EOF.
			runtime.Gosched()
			continue
		}
		err = c.onPullComplete(from, to, readBuffer, result, err)
		if from == clientSide && readBuffer != nil {
			recycleBuffer(readBuffer)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *connection) push(from, to direction, data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	c.writeBuffers[to] = base.NewDrainableIOBuffer(data)
	// A blocking Go Write has no separate submission result. Stamp it
	// as it starts, so a pending write does not defer idle cleanup.
	c.setLastWriteTime(to, c.proxy.now())
	rv, err := c.write(to, c.writeBuffers[to].Data())
	return c.onPushComplete(from, to, rv, err)
}

func (c *connection) disconnectSide(side direction, reason error) {
	if side == clientSide {
		c.clientSocket.disconnect(reason)
	} else if c.server != nil {
		_ = c.server.Close()
	}
}

func (c *connection) onBothDisconnected() {
	if c.runCallback != nil {
		var result error
		if err := c.errors[clientSide]; err != nil && err != base.ERR_CONNECTION_CLOSED && err != io.EOF {
			result = err
		}
		if err := c.errors[serverSide]; err != nil && err != base.ERR_CONNECTION_CLOSED && err != io.EOF {
			result = err
		}
		callback := c.runCallback
		c.runCallback = nil
		callback(c, result)
	}
}

func (c *connection) onPullError(from, to direction, err error) {
	c.finishOnce(func() {
		c.errors[from] = err
		c.disconnectSide(from, err)
		// Pull only runs after the preceding write to this side completed.
		c.disconnectSide(to, err)
		c.onBothDisconnected()
	})
}

func (c *connection) onPushError(from, to direction, err error) {
	if err != nil {
		// SpdyProxyClientSocket::OnClose runs the read callback first.
		// The Go writer can wake first, so let the reader deliver the
		// complete response and disconnect on EOF.
		if to == serverSide && errors.Is(err, http2.ErrResponseComplete) && c.clientSocket.stopWriting() {
			return
		}
		if to == clientSide && err == net.ErrClosed && !c.disconnected.Load() {
			// Local Close leaves accepted application writes for the other
			// Pull to drain. Its completion owns the final Disconnect.
			return
		}
		c.finishOnce(func() {
			c.errors[to] = err
			c.disconnectSide(serverSide, err)
			c.disconnectSide(clientSide, err)
			c.onBothDisconnected()
		})
	}
	// A concurrent Disconnect already closes both sides. There is no
	// interval in which a successful Push must close just the second one.
}

func (c *connection) onPullComplete(from, to direction, readBuffer *relayBuffer, result int, readErr error) error {
	if result <= 0 {
		if readErr == nil {
			readErr = io.EOF
		}
		c.onPullError(from, to, readErr)
		return readErr
	}
	if _, err := c.push(from, to, readBuffer[:result]); err != nil {
		return err
	}
	// A Go Reader may report both data and an error in one completion.
	if readErr != nil {
		c.onPullError(from, to, readErr)
	}
	return readErr
}

// A blocking Write returns at OnPushComplete. Loop over short writes
// in place of recursively dispatching an inline completion.
func (c *connection) onPushComplete(from, to direction, result int, err error) (int, error) {
	for err == nil {
		c.bytesPassedWithoutYielding[from] += result
		c.writeBuffers[to].DidConsume(result)
		size := c.writeBuffers[to].BytesRemaining()
		if size > 0 {
			c.setLastWriteTime(to, c.proxy.now())
			result, err = c.write(to, c.writeBuffers[to].Data())
			continue
		}
		break
	}

	written := c.writeBuffers[to].BytesConsumed()
	if err != nil {
		written += result // Go can return a prefix with the terminal error.
	}
	c.writeBuffers[to] = base.DrainableIOBuffer{}
	c.onPushError(from, to, err)

	if c.bytesPassedWithoutYielding[from] > http2.YieldAfterBytesRead || c.proxy.now().After(c.yieldAfterTime[from]) {
		c.bytesPassedWithoutYielding[from] = 0
		c.yieldAfterTime[from] = c.proxy.now().Add(http2.YieldAfterDuration)
		runtime.Gosched()
	}
	return written, err
}

func (c *connection) getServerPaddingType() (paddingType, bool) {
	return c.proxy.delegate.getProxyChainPaddingType(c.proxy.session.Chain)
}

func (c *connection) getLastWriteTime() time.Time {
	client := c.writeTime(clientSide)
	server := c.writeTime(serverSide)
	if client.After(server) {
		return client
	} else {
		return server
	}
}

// The connection keeps the key it was constructed with, even after its
// tunnel slot has rotated and released the old preamble getter.
func (c *connection) networkAnonymizationKey() base.NetworkAnonymizationKey {
	return c.nak
}
