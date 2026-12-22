// Copyright 2018 The Chromium Authors. All rights reserved.
// Copyright 2018 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/tools/naive/naive_connection.cc in NaiveProxy v154.0.8037.49-5.

package naive

import (
	"io"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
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
type connection struct {
	id    uint32
	proxy *Proxy
	nak   base.NetworkAnonymizationKey
	dial  *dialRequest

	nextState       connectionState
	connectCallback func(*connection, error)
	runCallback     func(*connection, error)
	*clientSocket
	serverSocketHandle socket.ClientSocketHandle
	server             *paddingSocket

	// Each Pull owns its source budget and the opposite socket's
	// write buffer until OnPushComplete finishes.
	readBuffers                [numDirections]*relayBuffer
	writeBuffers               [numDirections]base.DrainableIOBuffer
	errors                     [numDirections]error
	writePending               [numDirections]bool
	closed                     [numDirections]bool
	bytesPassedWithoutYielding [numDirections]int
	yieldAfterTime             [numDirections]time.Time

	fullDuplex    bool
	lastWriteTime [numDirections]time.Time

	// The peer can finish its response while the local FIN is pending.
	finPending bool
}

func newConnection(id uint32, proxy *Proxy, nak base.NetworkAnonymizationKey) *connection {
	return &connection{
		id:            id,
		proxy:         proxy,
		nak:           nak,
		nextState:     connectNone,
		clientSocket:  newClientSocket(),
		lastWriteTime: [numDirections]time.Time{proxy.nullTicks, proxy.nullTicks},
	}
}

// DeleteSoon runs the destructor after the current callback. A failed
// Connect may still own a socket even if no padding socket was installed.
func (c *connection) destroy() {
	c.disconnect(base.ERR_CONNECTION_CLOSED)
	c.serverSocketHandle.Reset()
}

// DialContext has already supplied a connected application endpoint and its
// destination. The application cannot issue an early write before it returns.
func (c *connection) connect(callback func(*connection, error)) error {
	if c.fullDuplex {
		return nil
	}
	c.nextState = connectServer
	rv := c.doLoop(nil)
	if rv == base.ERR_IO_PENDING {
		c.connectCallback = callback
	}
	return rv
}

func (c *connection) disconnect(reason error) {
	// Closing both sides invalidates posted Pull and I/O callbacks before
	// the proxy releases the connection on a later task.
	c.fullDuplex = false
	if c.dial != nil {
		c.serverSocketHandle.CancelRequest(true)
	}
	c.disconnectSide(serverSide, reason)
	c.disconnectSide(clientSide, reason)
	c.nextState = connectNone
	c.onBothDisconnected()
	c.connectCallback = nil
}

func (c *connection) doCallback(result error) {
	callback := c.connectCallback
	c.connectCallback = nil
	callback(c, result)
}

func (c *connection) onIOComplete(result error) {
	if c.nextState == connectNone {
		return
	}
	rv := c.doLoop(result)
	if rv != base.ERR_IO_PENDING {
		c.doCallback(rv)
	}
}

func (c *connection) doLoop(lastIOResult error) error {
	rv := lastIOResult
	for {
		state := c.nextState
		c.nextState = connectNone
		switch state {
		case connectServer:
			rv = c.doConnectServer()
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
	endpoint := url.NewSchemeHostPortWithPolicy("http", host, origin.Port, url.AlreadyCanonicalized)
	if !endpoint.IsValid() {
		return url.SchemeHostPort{}, base.ERR_ADDRESS_INVALID
	}
	return endpoint, nil
}

func (c *connection) doConnectServer() error {
	c.nextState = connectServerComplete
	return c.proxy.session.InitSocketHandleForHTTPRequest(c.dial.ctx, c.dial.endpoint,
		socket.LoadIgnoreLimits, base.MaximumPriority, c.nak, &c.serverSocketHandle, c.onIOComplete)
}

func (c *connection) doConnectServerComplete(result error) error {
	if result != nil {
		return result
	}
	serverPaddingType, ok := c.getServerPaddingType()
	if !ok {
		return base.ERR_INVALID_RESPONSE
	}
	c.server = newPaddingSocket(c.serverSocketHandle.Socket, serverPaddingType, serverSide)
	c.fullDuplex = true
	c.nextState = connectNone
	return nil
}

// Run starts one Pull in each direction. Neither a pending host read
// nor a slow application owns the sequence while waiting for completion.
func (c *connection) run(callback func(*connection, error)) error {
	if c.errors[clientSide] != nil || !c.isConnected(clientSide) {
		return c.errors[clientSide]
	}
	if c.errors[serverSide] != nil {
		return c.errors[serverSide]
	}
	c.runCallback = callback
	c.bytesPassedWithoutYielding[clientSide] = 0
	c.bytesPassedWithoutYielding[serverSide] = 0
	c.yieldAfterTime[clientSide] = c.proxy.now().Add(http.YieldAfterDuration)
	c.yieldAfterTime[serverSide] = c.yieldAfterTime[clientSide]

	// DialContext has no early client data to push.
	c.pull(clientSide, serverSide)
	c.pull(serverSide, clientSide)
	return base.ERR_IO_PENDING
}

func (c *connection) pull(from, to direction) {
	if c.errors[clientSide] != nil || c.errors[serverSide] != nil || !c.isConnected(from) {
		return
	}
	rv, err := c.read(from)
	if from == clientSide && rv == 0 && err == nil {
		c.finishWrite()
		return
	}
	if err != base.ERR_IO_PENDING {
		c.onPullComplete(from, to, rv, err)
	}
}

func (c *connection) push(from, to direction, size int) {
	c.writeBuffers[to] = base.NewDrainableIOBuffer(c.readBuffers[from][:size])
	c.writePending[to] = true
	rv, err := c.write(to, c.writeBuffers[to].Data())
	c.lastWriteTime[to] = c.proxy.now()
	if err != base.ERR_IO_PENDING {
		c.onPushComplete(from, to, rv, err)
	}
}

// Disconnect(Direction) closes just one endpoint. Keep the socket
// objects for concurrent LocalAddr and RemoteAddr calls from the host.
func (c *connection) disconnectSide(side direction, reason error) {
	if c.closed[side] {
		return
	}
	c.closed[side] = true
	if side == serverSide {
		if c.server != nil {
			c.server.disconnect()
		} else if c.serverSocketHandle.Socket != nil {
			_ = c.serverSocketHandle.Socket.Close()
		}
	} else {
		c.clientSocket.disconnect(reason)
	}
	c.writePending[side] = false
}

func (c *connection) isConnected(side direction) bool {
	if side == clientSide {
		return c.clientSocket != nil && !c.closed[clientSide]
	}
	return c.server != nil && !c.closed[serverSide]
}

func (c *connection) onBothDisconnected() {
	// A canceled host operation may still own either buffer. Drop our
	// references without returning live storage to the pool.
	c.readBuffers = [numDirections]*relayBuffer{}
	c.writeBuffers = [numDirections]base.DrainableIOBuffer{}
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
	c.errors[from] = err
	c.disconnectSide(from, err)
	if !c.writePending[to] {
		c.disconnectSide(to, err)
	}
	if !c.isConnected(from) && !c.isConnected(to) {
		c.onBothDisconnected()
	}
}

func (c *connection) onPushError(from, to direction, err error) {
	if err != nil {
		c.errors[to] = err
		c.disconnectSide(serverSide, err)
		c.disconnectSide(clientSide, err)
	} else if !c.isConnected(from) {
		c.disconnectSide(to, c.errors[from])
	}
	if !c.isConnected(from) && !c.isConnected(to) {
		c.onBothDisconnected()
	}
}

func (c *connection) onPullComplete(from, to direction, result int, err error) {
	if !c.isConnected(from) {
		return
	}
	if result <= 0 {
		if err == nil {
			err = io.EOF
		}
		c.onPullError(from, to, err)
		return
	}
	c.push(from, to, result)
}

func (c *connection) onPushComplete(from, to direction, result int, err error) {
	if !c.isConnected(to) {
		return
	}
	if err == nil && c.writePending[to] {
		c.bytesPassedWithoutYielding[from] += result
		buf := &c.writeBuffers[to]
		buf.DidConsume(result)
		size := buf.BytesRemaining()
		if size > 0 {
			rv, err := c.write(to, buf.Data())
			c.lastWriteTime[to] = c.proxy.now()
			if err != base.ERR_IO_PENDING {
				// A padded block can leave a suffix. Continue inline
				// when the transport completed the short write inline.
				c.onPushComplete(from, to, rv, err)
			}
			return
		}
	}

	c.writePending[to] = false
	c.releaseWriteBuffer(from, to)
	if err != nil && c.isConnected(from) && c.deferDisconnect(to, err) {
		return
	}
	// Check for termination even after a successful write.
	c.onPushError(from, to, err)
	if c.bytesPassedWithoutYielding[from] > http.YieldAfterBytesRead || c.proxy.now().After(c.yieldAfterTime[from]) {
		c.bytesPassedWithoutYielding[from] = 0
		c.yieldAfterTime[from] = c.proxy.now().Add(http.YieldAfterDuration)
		if c.runCallback != nil {
			c.proxy.session.Runner.PostTask(func() { c.pull(from, to) })
		}
	} else if c.runCallback != nil {
		c.pull(from, to)
	}
}

func (c *connection) getServerPaddingType() (paddingType, bool) {
	return c.proxy.delegate.getProxyChainPaddingType(c.proxy.session.Chain)
}

func (c *connection) getLastWriteTime() time.Time {
	client := c.lastWriteTime[clientSide]
	server := c.lastWriteTime[serverSide]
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
