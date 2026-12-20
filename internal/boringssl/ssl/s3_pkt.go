// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/s3_pkt.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"errors"
)

const errBadWriteRetry Reason = SSL_R_BAD_WRITE_RETRY

// HTTPS does not use TLS early data or SSL_MODE_ENABLE_PARTIAL_WRITE.
// QUIC application data is carried in STREAM frames outside SSL_write.
func (c *connection) writeAppData(in []byte) (int, error) {
	if c.writeShutdown.Load() != shutdownNone {
		return 0, SSL_R_PROTOCOL_IS_SHUTDOWN
	}
	totalBytesWritten := c.unreportedBytesWritten
	if len(in) < totalBytesWritten {
		return 0, SSL_R_BAD_LENGTH
	}
	in = in[totalBytesWritten:]
	for {
		maxSendFragment := maxPlainLength
		toWrite := len(in)
		if maxSendFragment < toWrite {
			toWrite = maxSendFragment
		}
		bytesWritten, err := c.doTLSWrite(recordApplicationData, in[:toWrite])
		if err != nil {
			c.unreportedBytesWritten = totalBytesWritten
			return 0, err
		}
		totalBytesWritten += bytesWritten
		in = in[bytesWritten:]
		if len(in) == 0 {
			c.unreportedBytesWritten = 0
			return totalBytesWritten, nil
		}
	}
}

// Keep the sealed record across retries. A non-blocking SSL_write owns its
// input until its callback completes, just as in do_tls_write. On a Go
// timeout the caller regains ownership and may move the buffer.
func (c *connection) doTLSWrite(typ byte, in []byte) (int, error) {
	if len(c.pendingWrite) != 0 {
		if len(c.pendingWrite) > len(in) ||
			(c.pendingWriteBorrowed && &c.pendingWrite[0] != &in[0]) ||
			(!c.pendingWriteBorrowed && !bytes.HasPrefix(in, c.pendingWrite)) ||
			c.pendingWriteType != typ {
			return 0, errBadWriteRetry
		}
	}

	if err := c.writeBufferFlush(); err != nil {
		return 0, err
	}
	if len(c.pendingWrite) > 0 {
		n := len(c.pendingWrite)
		c.pendingWrite = nil
		c.pendingWriteBorrowed = false
		return n, nil
	}
	if err := c.prepareWrite(typ, in); err != nil || len(c.writeBuffer.data) == 0 {
		return 0, err
	}
	if err := c.writeBufferFlush(); err != nil {
		if len(in) > 0 {
			c.pendingWrite = in
			c.pendingWriteBorrowed = typ == recordApplicationData
			c.pendingWriteType = typ
		}
		return 0, err
	}
	return len(in), nil
}

// The read side may need to enqueue a KeyUpdate while this writer is
// blocked on the transport. Detach the sealed flight before doing any I/O.
func (c *connection) prepareWrite(typ byte, in []byte) error {
	c.sealMu.Lock()
	defer c.sealMu.Unlock()
	buf := &c.writeBuffer
	if len(in) > maxPlainLength || len(buf.data) != 0 {
		return ERR_R_INTERNAL_ERROR
	}
	if err := c.flushPendingHSData(); err != nil {
		return err
	}
	pendingFlight := c.pendingFlight[c.pendingFlightOffset:]
	maxOut := len(pendingFlight)
	if len(in) != 0 {
		maxCiphertextLen := len(in) + c.maxSealOverhead()
		if maxCiphertextLen < len(in) || maxOut+maxCiphertextLen < maxOut {
			return ERR_R_OVERFLOW
		}
		maxOut += maxCiphertextLen
	}
	if maxOut == 0 {
		return nil
	}
	if err := buf.ensureCap(maxOut); err != nil {
		return err
	}
	if len(pendingFlight) != 0 {
		copy(buf.remaining(), pendingFlight)
		c.pendingFlight = nil
		c.pendingFlightOffset = 0
		buf.didWrite(len(pendingFlight))
	}
	if len(in) != 0 {
		n, err := c.sealRecord(buf.remaining(), typ, in)
		if err != nil {
			return err
		}
		buf.didWrite(n)
	}

	c.keyUpdatePending = false
	return nil
}

func (c *connection) openAppData(outAlert *byte, in []byte) ([]byte, int, openRecordResult, error) {
	typ, body, consumed, ret, err := c.openRecord(outAlert, in)
	if ret != openRecordSuccess {
		return nil, consumed, ret, err
	}
	if typ == recordHandshake {
		if !c.appendHandshakeData(body) {
			*outAlert = SSL_AD_INTERNAL_ERROR
			return nil, consumed, openRecordError, fail(*outAlert, errors.New("could not append TLS handshake data"))
		}
		return nil, consumed, openRecordDiscard, nil
	}
	if typ != recordApplicationData {
		*outAlert = SSL_AD_UNEXPECTED_MESSAGE
		return nil, consumed, openRecordError, fail(*outAlert, SSL_R_UNEXPECTED_RECORD)
	}
	if len(body) == 0 {
		return nil, consumed, openRecordDiscard, nil
	}
	return body, consumed, openRecordSuccess, nil
}

func (c *connection) openChangeCipherSpec(outAlert *byte, in []byte) (int, openRecordResult, error) {
	typ, body, consumed, ret, err := c.openRecord(outAlert, in)
	if ret != openRecordSuccess {
		return consumed, ret, err
	}
	if typ != recordChangeCipherSpec {
		*outAlert = SSL_AD_UNEXPECTED_MESSAGE
		return consumed, openRecordError, fail(*outAlert, SSL_R_UNEXPECTED_RECORD)
	}
	if len(body) != 1 || body[0] != 1 {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return consumed, openRecordError, fail(*outAlert, SSL_R_BAD_CHANGE_CIPHER_SPEC)
	}
	return consumed, openRecordSuccess, nil
}

// Sending a fatal alert must preserve the caller's protocol error.
func (c *connection) sendAlert(level, desc byte) {
	if !c.isQUIC() {
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
	}
	_ = c.sendAlertImpl(level, desc)
}

func (c *connection) sendAlertImpl(level, desc byte) error {
	shutdown := shutdownError
	if level == alertWarning && desc == SSL_AD_CLOSE_NOTIFY {
		shutdown = shutdownCloseNotify
	}
	if !c.writeShutdown.CompareAndSwap(shutdownNone, shutdown) {
		return SSL_R_PROTOCOL_IS_SHUTDOWN
	}
	c.alertDispatch = true
	c.sendAlertBytes[0] = level
	c.sendAlertBytes[1] = desc
	if len(c.writeBuffer.data) == 0 {
		return c.dispatchAlert()
	}
	return errBadWriteRetry
}

func (c *connection) dispatchAlert() error {
	if c.isQUIC() {
		if err := c.quic.SendAlert(c.writeLevel, c.sendAlertBytes[1]); err != nil {
			return errors.Join(err, SSL_R_QUIC_INTERNAL_ERROR)
		}
	} else {
		if c.writeErr != nil {
			return c.writeErr
		}
		if _, err := c.doTLSWrite(recordAlert, c.sendAlertBytes[:]); err != nil {
			return err
		}
	}
	c.alertDispatch = false
	return nil
}
