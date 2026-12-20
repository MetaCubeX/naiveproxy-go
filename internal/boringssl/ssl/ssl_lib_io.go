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

// SetBIO attaches the shared read/write BIO before starting the handshake.
// The socket owns its transport, deadlines and cancellation. Its BIO must
// return ErrWantRead or ErrWantWrite instead of blocking.
func (c *Conn) SetBIO(ctx context.Context, transport io.ReadWriter) {
	c.transport = transport
	c.hs.ctx = ctx
}

// Handshake runs SSL_do_handshake on the read sequence. It can also be
// entered from SSL_write before the first handshake has finished.
func (c *Conn) Handshake() error {
	// SSL_do_handshake is a no-op once the initial handshake is complete.
	// A blocking SSL_read may already own the read sequence.
	if c.HandshakeComplete() {
		return nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.hs == nil {
		return nil
	}
	if c.writeShutdown.Load() != shutdownNone && c.hs.wait != hsError {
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
	c.readMu.Lock()
	defer c.readMu.Unlock()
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
	c.readMu.Lock()
	defer c.readMu.Unlock()
	n, err := c.read(buf)
	if err != nil {
		c.handleReadError(err)
	}
	return n, err
}

func (c *connection) handleReadError(err error) {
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
func (c *connection) handleWriteError(err error) (int, error) {
	if WantsIO(err) || err == SSL_R_BIO_NOT_SET || err == ErrWantCertificateVerify || err == errBadWriteRetry || err == SSL_R_BAD_LENGTH {
		return 0, err
	}
	if (err == SSL_R_PROTOCOL_IS_SHUTDOWN || err == net.ErrClosed) && c.writeShutdown.Load() != shutdownNone {
		if c.sendAlertBytes[0] != alertFatal { // Only CloseWrite and Abort are host shutdowns.
			err = net.ErrClosed
		}
		if c.pendingWriteBorrowed {
			return c.discardPendingWrite(), err
		}
		return 0, err
	}
	total := c.unreportedBytesWritten
	c.unreportedBytesWritten = 0
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		c.writeErr = err
		c.pendingWrite = nil
		c.writeBuffer.clear()
	} else if c.pendingWriteBorrowed {
		c.pendingWrite = bytes.Clone(c.pendingWrite)
	}
	c.pendingWriteBorrowed = false
	return total, err
}

// The caller chooses the alert at the ssl_send_alert call site. Never
// infer an alert from a verifier or QUIC callback's own error chain.
func (c *connection) sendFatal(desc byte, reason error) error {
	c.sendAlert(alertFatal, desc)
	return fail(desc, reason)
}

// Abort drops the non-blocking BIO's pending record state on Disconnect.
// It reports the plaintext prefix already accepted by the BIO. This is
// called on the socket sequence, outside any concurrent TLS operation.
func (c *Conn) Abort() int {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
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
	c.NewSession = nil
	c.sendAlertBytes = [2]byte{}
	c.writeShutdown.Store(shutdownError)
	return c.discardPendingWrite()
}

func (c *connection) discardPendingWrite() int {
	n := c.unreportedBytesWritten
	c.unreportedBytesWritten = 0
	c.pendingWrite = nil
	c.writeBuffer.clear()
	c.pendingWriteBorrowed = false
	return n
}

func (c *Conn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	// Retrying a pending close_notify must reuse its sealed record.
	if len(c.pendingWrite) != 0 && c.writeShutdown.Load() != shutdownCloseNotify {
		return errBadWriteRetry
	}
	return c.shutdown()
}

// CipherSuite exposes the current protocol ID to the QUIC binding.
func (c *connection) CipherSuite() uint16 {
	if cipher := c.GetCurrentCipher(); cipher != nil {
		return cipher.ProtocolID()
	}
	return 0
}
