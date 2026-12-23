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

func peerIP(conn *base.HostStream) string {
	if conn == nil {
		return ""
	}
	addr := conn.RemoteAddr()
	if addr == nil {
		return ""
	}
	if tcp, ok := addr.(*net.TCPAddr); ok {
		if tcp == nil || tcp.IP.To16() == nil {
			return ""
		}
		return tcp.IP.String()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if ip := net.ParseIP(host); err == nil && ip != nil {
		return ip.String()
	}
	return ""
}

// Go-specific transport state. All callbacks run on the network sequence.
type socketIO struct {
	stopWatching       func()
	alertTimer         *chromium.DelayedTaskHandle
	alertPending       bool
	connectErr         error
	observeIdle        bool
	idleByte           [1]byte
	closeWriteCallback func(int, error)
}

func (c *Conn) cancelConnectCallback() {
	c.userConnectCallback = nil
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
	var alert *bssl.AlertError
	if rv != nil && errors.As(rv, &alert) && !alert.Remote && c.transportAdapter.writeError == base.ERR_IO_PENDING {
		if _, async := c.streamSocket.Conn.(base.AsyncWriteSocket); !async {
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
	if !c.disconnected {
		c.doPeek()
		c.probeIdleTransport()
	}
}

// CloseWriteAsync drains close_notify after all accepted application data.
func (c *Conn) CloseWriteAsync(callback func(int, error)) error {
	if c.disconnected {
		return net.ErrClosed
	}
	if c.userWriteCallback != nil || c.closeWriteCallback != nil {
		return base.ERR_UNEXPECTED
	}
	c.observeIdle = false
	rv := c.flushCloseWrite()
	if rv == base.ERR_IO_PENDING {
		c.closeWriteCallback = callback
	}
	return rv
}

func (c *Conn) flushCloseWrite() error {
	if err := c.ssl.CloseWrite(); err != nil {
		return mapPayloadError(err)
	}
	if c.transportAdapter.writeError != nil && c.transportAdapter.writeError != base.ERR_IO_PENDING {
		return mapPayloadError(c.transportAdapter.writeError)
	}
	if c.transportAdapter.writeBufferUsed != 0 {
		return base.ERR_IO_PENDING
	}
	return nil
}

// Retry a partially buffered close_notify only after the host has drained
// the BIO. A read event cannot complete a local half-close.
func (c *Conn) onWriteDrained() {
	if c.alertPending {
		c.doConnectCallback(c.connectErr)
	} else if callback := c.closeWriteCallback; callback != nil {
		if err := c.flushCloseWrite(); err != base.ERR_IO_PENDING {
			c.closeWriteCallback = nil
			callback(0, err)
		}
	}
}

// CloseAsync invalidates protocol callbacks on the network sequence.
// A retry waits for the old host connection to close before dialing again.
func (c *Conn) CloseAsync(done func()) error {
	if c.disconnected {
		return nil
	}
	c.disconnect()
	if c.streamSocket == nil {
		return nil
	}
	return c.streamSocket.CloseAsync(done)
}

func (c *Conn) Close() error {
	_ = c.CloseAsync(nil)
	return nil
}

func (c *Conn) RemoteAddr() net.Addr { return c.streamSocket.RemoteAddr() }
func (c *Conn) LocalAddr() net.Addr  { return c.streamSocket.LocalAddr() }

// ObserveIdleTransport arms a single-byte transport read for a parked
// socket when the host cannot inspect its receive queue. A subsequent
// application read can use the same outstanding BIO operation.
func (c *Conn) ObserveIdleTransport() {
	if !c.completedConnect || c.disconnected || c.userReadCallback != nil || c.userWriteCallback != nil || c.closeWriteCallback != nil {
		return
	}
	if _, ok := c.streamSocket.Conn.(interface{ IsConnectedAndIdle() bool }); ok {
		return
	}
	c.observeIdle = true
	c.probeIdleTransport()
}

// Let the regular DoPeek task run first. A readiness callback alone
// carries no data, so retry the probe when it fires. A blocking Read
// leaves its byte in the BIO, where only SSL_read can consume it.
func (c *Conn) probeIdleTransport() {
	a := c.transportAdapter
	if c.observeIdle && c.peekComplete && a.readResult == 0 && a.readError == nil && (a.writeError == nil || a.writeError == base.ERR_IO_PENDING) {
		// Supply storage but no output. Even a synchronous ReadIfReady
		// leaves the byte at readOffset for the next TLS record.
		a.bioRead(nil, c.idleByte[:])
	}
}

// DoPayloadRead and DoPayloadWrite report socket-level waits to their
// callers. Keep host errors intact and retain the BoringSSL diagnostic
// alongside the Chromium error code on TLS failures.
func mapPayloadError(err error) error {
	if err == nil {
		return nil
	}
	code := mapLastOpenSSLError(err)
	if code == base.ERR_IO_PENDING {
		return base.ERR_IO_PENDING
	}
	var alert *bssl.AlertError
	var reason bssl.Reason
	if !errors.As(err, &alert) && !errors.As(err, &reason) {
		return err
	}
	if errors.Is(err, code) {
		return err
	}
	return fmt.Errorf("%w: %w", code, err)
}
