// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go transport adapters for ssl/ssl_lib.cc and ssl/s3_pkt.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"context"
	"io"
	"net"
)

// SetBIO attaches the shared read/write BIO before starting the handshake.
// The socket owns its transport, deadlines and cancellation. Its BIO must
// return ErrWantRead or ErrWantWrite instead of blocking.
func (c *Conn) SetBIO(ctx context.Context, transport io.ReadWriter) {
	c.transport = transport
	c.hs.ctx = ctx
}

// InitQUIC binds the verifier's lifetime without driving the handshake.
// As in BoringSSL, SSL_provide_quic_data may already have queued input.
func (q *Conn) InitQUIC(ctx context.Context) error {
	if q.readError != nil {
		return q.readError
	}
	if !q.isQUIC() || q.hs == nil || q.hs.ctx != nil {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	q.hs.ctx = ctx
	return nil
}

// Handshake runs SSL_do_handshake with the lifetime of the connect job.
func (c *Conn) Handshake() error {
	if c.closed {
		return net.ErrClosed
	}
	if !c.InInit() || c.hs.wait == hsError {
		return c.doHandshake()
	}
	if c.writeShutdown != shutdownNone {
		if err := c.checkReadError(); err != nil {
			return err
		}
		return net.ErrClosed
	}
	ctx := c.hs.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err := c.doHandshake()
	if c.isQUIC() {
		// Returning in 0-RTT keeps the same handshake context.
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil && c.hs != nil {
		// TLS 1.2 False Start. The remaining handshake belongs to the
		// socket, not to the context used to establish it.
		c.hs.ctx = context.Background()
	}
	return err
}

func (c *Conn) handleReadError(err error) {
	// A failed BIO_read can report a write error while a socket read is
	// still pending. Keep the partial record for that read. Record and
	// post-handshake failures are saved at their respective call sites.
	if c.readShutdown == shutdownNone {
		if err != io.ErrUnexpectedEOF || len(c.readBuffer.data) == 0 {
			return
		}
		// A Go Reader reached EOF inside a record.
		c.setReadError(err)
	}
	c.readBuffer.clear()
}

// The caller chooses the alert at the ssl_send_alert call site. Never
// infer an alert from a verifier or QUIC callback's own error chain.
func (c *Conn) sendFatal(desc byte, reason error) error {
	c.sendAlert(alertFatal, desc)
	return fail(desc, reason)
}

// Abort releases pending records and handshake input after the socket
// or QUIC crypto stream has detached its callbacks.
func (c *Conn) Abort() {
	c.closed = true
	c.setReadError(net.ErrClosed)
	c.transport = nil
	c.hsBuf = nil
	c.pendingHSData = nil
	c.pendingFlight = nil
	c.pendingFlightOffset = 0
	c.pendingAppData = nil
	c.readBuffer.clear()
	// Drop the callbacks and config while keeping session metadata available.
	c.quicMethod = nil
	c.hs = nil
	c.config = nil
	c.ctx = nil
	c.exData = nil
	c.sendAlertBytes = [2]byte{}
	c.writeShutdown = shutdownError
	c.unreportedBytesWritten = 0
	c.pendingWrite = nil
	c.writeBuffer.clear()
}

func (c *Conn) CloseWrite() error {
	// Retrying a pending close_notify must reuse its sealed record.
	if len(c.pendingWrite) != 0 && c.writeShutdown != shutdownCloseNotify {
		return SSL_R_BAD_WRITE_RETRY
	}
	// CloseWrite never advances to the receive step of SSL_shutdown.
	if c.writeShutdown == shutdownCloseNotify && !c.alertDispatch {
		return nil
	}
	_, err := c.shutdown()
	return err
}
