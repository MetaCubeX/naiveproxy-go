// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go transport adapters for ssl/ssl_lib.cc and ssl/s3_pkt.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
)

func WantsIO(err error) bool {
	return err == ErrWantRead || err == ErrWantWrite
}

// SetBIO attaches the shared read/write BIO before starting the handshake.
// The socket owns its transport, deadlines and cancellation. Its BIO must
// return ErrWantRead or ErrWantWrite instead of blocking.
func (c *Conn) SetBIO(ctx context.Context, transport io.ReadWriter) {
	c.transport = transport
	c.hs.ctx = ctx
}

// InitQUIC is the Go lifetime boundary. It checks the callbacks and binds ctx
// exactly once. It does not run SSL_do_handshake or emit a ClientHello.
func (q *Conn) InitQUIC(ctx context.Context) error {
	if q.quicClosed {
		return net.ErrClosed
	}
	if q.quicStarted {
		return errors.New("TLS: QUIC handshake already started")
	}
	if q.readErr != nil {
		return q.readErr
	}
	if q.quicMethod == nil {
		return errors.New("TLS: missing QUIC callbacks")
	}
	q.quicStarted = true
	q.hs.ctx = ctx
	return nil
}

// CloseQUIC detaches the Go owner and any outstanding handshake state.
func (q *Conn) CloseQUIC() {
	q.quicClosed = true
	q.writeShutdown = shutdownError
	q.hs = nil
	q.hsBuf = nil
	q.config = nil
	q.ctx = nil
	q.exData = nil
}

// Handshake runs SSL_do_handshake with the lifetime of the connect job.
func (c *Conn) Handshake() error {
	if c.isQUIC() {
		if c.quicClosed {
			return net.ErrClosed
		}
		if !c.quicStarted {
			return errors.New("TLS: QUIC handshake not started")
		}
		// A saved handshake error takes precedence over cancellation.
		if c.InInit() && c.hs.wait != hsError {
			if err := c.hs.ctx.Err(); err != nil {
				return err
			}
		}
		return c.doHandshake()
	}

	if !c.InInit() {
		return c.doHandshake()
	}
	if c.writeShutdown != shutdownNone && c.hs.wait != hsError {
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

// Peek is SSLClientSocketImpl::DoPeek's one-byte SSL_peek. The record
// remains available to the next SSL_read.
func (c *Conn) Peek() error {
	var buf [1]byte
	_, err := c.peek(buf[:])
	if err != nil {
		c.handleReadError(err)
	}
	return err
}

func (c *Conn) Read(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}

	n, err := c.read(buf)
	if err != nil {
		c.handleReadError(err)
	}
	return n, err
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

// Translate SSL_write's retry contract to net.Conn. A BIO retry retains
// the caller's buffer. A Go timeout returns the completed prefix to the
// caller and must detach any borrowed suffix before returning.
func (c *Conn) handleWriteError(err error) (int, error) {
	if WantsIO(err) || err == SSL_R_BIO_NOT_SET || err == ErrWantCertificateVerify || err == errBadWriteRetry || err == SSL_R_BAD_LENGTH {
		return 0, err
	}
	if (err == SSL_R_PROTOCOL_IS_SHUTDOWN || err == net.ErrClosed) && c.writeShutdown != shutdownNone {
		if c.sendAlertBytes[0] != alertFatal { // Only CloseWrite and Abort are host shutdowns.
			err = net.ErrClosed
		}
		if len(c.pendingWrite) != 0 && c.pendingWriteType == recordApplicationData {
			return c.discardPendingWrite(), err
		}
		return 0, err
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		c.writeErr = err
		return c.discardPendingWrite(), err
	}
	total := c.unreportedBytesWritten
	c.unreportedBytesWritten = 0
	if len(c.pendingWrite) != 0 && c.pendingWriteType == recordApplicationData {
		c.pendingWrite = bytes.Clone(c.pendingWrite)
		c.pendingWriteCopied = true
	}
	return total, err
}

// The caller chooses the alert at the ssl_send_alert call site. Never
// infer an alert from a verifier or QUIC callback's own error chain.
func (c *Conn) sendFatal(desc byte, reason error) error {
	c.sendAlert(alertFatal, desc)
	return fail(desc, reason)
}

// Abort drops the non-blocking BIO's pending record state on Disconnect.
// It reports the plaintext prefix already accepted by the BIO. This is
// called on the socket sequence after detaching the callbacks.
func (c *Conn) Abort() int {
	c.setReadError(net.ErrClosed)
	c.pendingAppData = nil
	c.readBuffer.clear()
	// Drop the callbacks and config while keeping session metadata available.
	if c.hs != nil {
		c.hs.config = nil
		c.hs.ctx = nil
	}
	c.config = nil
	c.ctx = nil
	c.exData = nil
	c.sendAlertBytes = [2]byte{}
	c.writeShutdown = shutdownError
	return c.discardPendingWrite()
}

func (c *Conn) discardPendingWrite() int {
	n := c.unreportedBytesWritten
	c.unreportedBytesWritten = 0
	c.pendingWrite = nil
	c.writeBuffer.clear()
	c.pendingWriteCopied = false
	return n
}

func (c *Conn) CloseWrite() error {
	// Retrying a pending close_notify must reuse its sealed record.
	if len(c.pendingWrite) != 0 && c.writeShutdown != shutdownCloseNotify {
		return errBadWriteRetry
	}
	return c.shutdown()
}
