// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go socket adapters for net/socket/ssl_client_socket_impl.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

func peerIP(conn net.Conn) string {
	if conn == nil {
		return ""
	}
	addr := conn.RemoteAddr()
	if addr == nil {
		return ""
	}
	if tcp, ok := addr.(*net.TCPAddr); ok && len(tcp.IP) > 0 {
		return tcp.IP.String()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return ""
}

// The network sequence runs protocol callbacks. mu also protects the
// standalone blocking socket API, with one Go caller per direction.
type socketIO struct {
	mu              sync.Mutex
	changed         sync.Cond
	readMu, writeMu sync.Mutex
	connectCallback func(error)
	stopWatching    func()
	alertTimer      *chromium.DelayedTaskHandle
	alertPending    bool
	connectErr      error
	connecting      bool
	observeIdle     bool
}

// Each direction has at most one pending user operation. The caller retains
// the application buffer until the operation has completed or disconnected.
type socketOperation struct {
	complete            func(int, error)
	buf                 []byte
	n                   int
	err                 error
	pending, closeWrite bool
}

func (c *Conn) dispatch(f func()) {
	if c.context != nil && c.context.Runner != nil {
		c.context.Runner.PostTask(f)
		return
	}
	f()
}

func (c *Conn) postTask(f func()) {
	if c.context != nil && c.context.Runner != nil {
		c.context.Runner.PostTask(f)
		return
	}
	go f()
}

func (c *Conn) onConnectCanceled(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.doConnectCallback(err)
}

func (c *Conn) cancelConnectCallback() {
	c.connectCallback = nil
	if c.stopWatching != nil {
		c.stopWatching()
		c.stopWatching = nil
	}
	c.alertTimer.CancelTask()
	c.alertTimer = nil
}

// A blocking net.Conn may still own a locally generated fatal alert.
// Give it one second to drain without delaying a peer alert or timeout.
func (c *Conn) finishHandshake(rv error) error {
	c.connecting = false
	c.connectErr = rv
	c.changed.Broadcast()
	if alert, ok := rv.(*bssl.AlertError); ok && !alert.Remote && c.bio.writing {
		if _, async := c.bio.Conn.(asyncWriteSocket); !async {
			c.alertPending = true
			if runner := c.context.Runner; runner != nil {
				c.alertTimer = runner.PostCancelableDelayedTask(func() {
					c.mu.Lock()
					defer c.mu.Unlock()
					c.doConnectCallback(c.connectErr)
				}, time.Second)
			}
			return base.ERR_IO_PENDING
		}
	}
	return rv
}

func (c *Conn) postHandshakePeek() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.doPeek()
		c.probeIdleTransport()
	}
}

// ReadAsync and WriteAsync run on the network sequence. ERR_IO_PENDING
// transfers the buffer to the socket until completion or Disconnect.
func (c *Conn) ReadAsync(b []byte, complete func(int, error)) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.userRead.pending || c.userReadCallback != nil {
		return 0, base.ERR_UNEXPECTED
	}
	c.observeIdle = false
	n, err := c.read(b)
	if !bssl.WantsIO(err) {
		return n, err
	}
	c.userRead.complete = complete
	return 0, base.ERR_IO_PENDING
}

func (c *Conn) WriteAsync(b []byte, complete func(int, error)) (int, error) {
	return c.writeAsync(b, false, complete)
}

func (c *Conn) CloseWriteAsync(complete func(int, error)) error {
	_, err := c.writeAsync(nil, true, complete)
	return err
}

func (c *Conn) writeAsync(b []byte, fin bool, complete func(int, error)) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.userWrite.pending {
		return 0, base.ERR_UNEXPECTED
	}
	if deadlineReached(c.bio.writeDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	c.observeIdle = false
	n, err := c.write(b, fin)
	if !bssl.WantsIO(err) {
		return n, err
	}
	c.userWrite.complete = complete
	return 0, base.ERR_IO_PENDING
}

func (c *Conn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.userReadCallback != nil && !c.closed {
		c.changed.Wait()
	}
	if c.closed {
		return 0, net.ErrClosed
	}
	c.observeIdle = false
	if n, err := c.read(b); !bssl.WantsIO(err) {
		return n, err
	}
	for c.userRead.pending {
		c.changed.Wait()
	}
	n, err := c.userRead.n, c.userRead.err
	c.userRead = socketOperation{}
	return n, err
}

func (c *Conn) ReadIfReady(b []byte, ready func(error)) (int, error) {
	if len(b) == 0 || ready == nil {
		return 0, base.ERR_INVALID_ARGUMENT
	}
	if !c.readMu.TryLock() {
		return 0, base.ERR_UNEXPECTED
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.readMu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.userReadCallback != nil {
		return 0, base.ERR_UNEXPECTED
	}
	c.observeIdle = false
	n, err := c.readIfReady(b, ready)
	if bssl.WantsIO(err) {
		return 0, base.ERR_IO_PENDING
	}
	return n, err
}

// CancelReadIfReady drops the user callback. Other pending operations may
// still need the same lower-layer read, so it is never canceled here.
func (c *Conn) CancelReadIfReady() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cancelReadIfReady()
	c.changed.Broadcast()
	return nil
}

func (c *Conn) Write(p []byte) (int, error) { return c.writeOperation(p, false, nil) }

// WriteWithPending notifies the caller if SSL_write actually yields.
// The callback may schedule work, but must not call back into the socket.
func (c *Conn) WriteWithPending(p []byte, pending func()) (int, error) {
	return c.writeOperation(p, false, pending)
}

func (c *Conn) writeOperation(p []byte, closeWrite bool, pending func()) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if deadlineReached(c.bio.writeDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	c.observeIdle = false
	if n, err := c.write(p, closeWrite); !bssl.WantsIO(err) {
		return n, err
	}
	if pending != nil {
		pending()
	}
	for c.userWrite.pending {
		c.changed.Wait()
	}
	n, err := c.userWrite.n, c.userWrite.err
	c.userWrite = socketOperation{}
	return n, err
}

// CloseWrite sends close_notify behind all accepted data and waits for the
// host to drain it. The independent read side may continue to receive data.
func (c *Conn) CloseWrite() error {
	_, err := c.writeOperation(nil, true, nil)
	return err
}

func (c *Conn) flushCloseWrite() (int, error) {
	if err := c.tls.CloseWrite(); err != nil {
		return 0, mapPayloadError(err)
	}
	if c.bio.writeErr != nil {
		return 0, mapPayloadError(c.bio.writeErr)
	}
	if c.bio.writeUsed != 0 {
		return 0, bssl.ErrWantWrite
	}
	return 0, nil
}

// Disconnect tears down a TLS socket on its network sequence before
// releasing the underlying host connection. HTTP/1 may also pass plain TCP.
func Disconnect(runner *chromium.SingleThreadTaskRunner, conn net.Conn) {
	if socket, ok := conn.(*Conn); ok {
		conn = socket.detach()
		if conn == nil {
			return
		}
	}
	base.CloseHost(runner, conn, nil)
}

// A retry must release its old connection before starting another attempt.
func (c *Conn) DisconnectForRetry(done func()) error {
	if conn := c.detach(); conn != nil {
		return base.CloseHost(c.context.Runner, conn, done)
	}
	return nil
}

func (c *Conn) Close() error {
	if conn := c.detach(); conn != nil {
		return conn.Close()
	}
	return nil
}

func (c *Conn) detach() net.Conn {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.disconnect()
	c.mu.Unlock()
	// Disconnect aborts a pending host operation without waiting on the
	// application's readMu or writeMu, or flushing queued ciphertext.
	return c.bio.Conn
}

func (c *Conn) GetSSLInfo(info *Info) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.getSSLInfo(info)
}

func (c *Conn) LocalAddr() net.Addr                { return c.bio.Conn.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.bio.Conn.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.setDeadline(t, true, true) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.setDeadline(t, true, false) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.setDeadline(t, false, true) }

func (c *Conn) setDeadline(t time.Time, read, write bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	a := c.bio
	var err error
	switch {
	case read && write:
		err = a.Conn.SetDeadline(t)
	case read:
		err = a.Conn.SetReadDeadline(t)
	default:
		err = a.Conn.SetWriteDeadline(t)
	}
	if err != nil {
		return err
	}
	if read {
		a.readEpoch++
		a.readDeadline = t
		if isTimeout(a.readErr) {
			a.readErr = nil
		}
		if isTimeout(c.pendingReadErr) {
			c.pendingReadErr = nil
		}
	}
	if write {
		a.writeEpoch++
		a.writeDeadline = t
		// A timed-out fatal alert has already signaled the Connect
		// waiter. Do not queue another completion for the same alert.
		if c.connectErr == nil && isTimeout(a.writeErr) {
			a.writeErr = nil
			a.socketWrite()
		}
	}
	return nil
}

// ObserveIdleTransport arms a single-byte transport read for a parked
// socket when the host cannot inspect its receive queue. A subsequent
// application read can use the same outstanding BIO operation.
func (c *Conn) ObserveIdleTransport() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.completedConnect || c.closed || c.userRead.pending || c.userReadCallback != nil || c.userWrite.pending {
		return
	}
	if _, ok := c.bio.Conn.(interface{ IsConnectedAndIdle() bool }); ok {
		return
	}
	c.observeIdle = true
	c.probeIdleTransport()
}

// Let the regular DoPeek task run first. A readiness callback alone
// carries no data, so retry the probe when it fires. A blocking Read
// leaves its byte in the BIO, where only SSL_read can consume it.
func (c *Conn) probeIdleTransport() {
	a := c.bio
	if c.observeIdle && c.peekComplete && !a.reading && !a.hasPendingReadData() && a.readErr == nil && a.writeErr == nil {
		a.socketRead(1)
	}
}

// MapHandshakeError maps the initial HTTPS proxy handshake for SSLConnectJob.
func MapHandshakeError(err error) base.NetError {
	if errors.Is(err, bssl.ErrWantX509Lookup) {
		return base.ERR_SSL_CLIENT_AUTH_CERT_NEEDED
	}
	if err == bssl.ErrWantCertificateVerify {
		return base.ERR_IO_PENDING
	}
	return mapLastOpenSSLError(err)
}

// Keep the host's transport errors intact. A TLS failure on the application
// path carries both the Chromium error code and the BoringSSL diagnostic.
func mapPayloadError(err error) error {
	if err == nil || bssl.WantsIO(err) {
		return err
	}
	var alert *bssl.AlertError
	var reason bssl.Reason
	if !errors.As(err, &alert) && !errors.As(err, &reason) {
		return err
	}
	code := mapLastOpenSSLError(err)
	if errors.Is(err, code) {
		return err
	}
	return fmt.Errorf("%w: %w", code, err)
}
