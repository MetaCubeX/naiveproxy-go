// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go socket adapters for net/socket/ssl_client_socket_impl.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"errors"
	"fmt"
	"net"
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

// Go-specific transport state. All callbacks run on the network sequence.
type socketIO struct {
	connectCallback func(error)
	stopWatching    func()
	alertTimer      *chromium.DelayedTaskHandle
	alertPending    bool
	connectErr      error
	observeIdle     bool
	closeWrite      bool
}

func (c *Conn) cancelConnectCallback() {
	c.connectCallback = nil
	c.alertPending = false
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
	c.connectErr = rv
	if alert, ok := rv.(*bssl.AlertError); ok && !alert.Remote && c.bio.writing {
		if _, async := c.bio.Conn.(asyncWriteSocket); !async {
			c.alertPending = true
			c.alertTimer = c.context.Runner.PostCancelableDelayedTask(func() {
				c.doConnectCallback(c.connectErr)
			}, time.Second)
			return base.ERR_IO_PENDING
		}
	}
	return rv
}

func (c *Conn) postHandshakePeek() {
	if !c.closed {
		c.doPeek()
		c.probeIdleTransport()
	}
}

func (c *Conn) ReadIfReady(buf []byte, ready func(error)) (int, error) {
	if len(buf) == 0 || ready == nil {
		return 0, base.ERR_INVALID_ARGUMENT
	}
	return c.readIfReady(buf, func(_ int, err error) { ready(err) })
}

// CloseWriteAsync drains close_notify after all accepted application data.
func (c *Conn) CloseWriteAsync(callback func(int, error)) error {
	if c.closed {
		return net.ErrClosed
	}
	if c.userWriteCallback != nil {
		return base.ERR_UNEXPECTED
	}
	c.observeIdle = false
	_, rv := c.flushCloseWrite()
	if bssl.WantsIO(rv) {
		c.closeWrite = true
		c.userWriteCallback = callback
		return base.ERR_IO_PENDING
	}
	return rv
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

// A retry must release its old connection before starting another attempt.
func (c *Conn) DisconnectForRetry(done func()) error {
	if conn := c.detach(); conn != nil {
		return base.CloseHost(c.context.Runner, conn, done)
	}
	return nil
}

func (c *Conn) Close() error {
	if conn := c.detach(); conn != nil {
		base.CloseHost(c.context.Runner, conn, nil)
	}
	return nil
}

func (c *Conn) detach() net.Conn {
	if c.closed {
		return nil
	}
	c.disconnect()
	return c.bio.Conn
}

func (c *Conn) LocalAddr() net.Addr  { return c.bio.Conn.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.bio.Conn.RemoteAddr() }

// ObserveIdleTransport arms a single-byte transport read for a parked
// socket when the host cannot inspect its receive queue. A subsequent
// application read can use the same outstanding BIO operation.
func (c *Conn) ObserveIdleTransport() {
	if !c.completedConnect || c.closed || c.userReadCallback != nil || c.userWriteCallback != nil {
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
