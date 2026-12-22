// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/s3_pkt.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import "errors"

func (c *Conn) tlsWriteAppData(outNeedsHandshake *bool, in []byte) (int, error) {
	*outNeedsHandshake = false
	if c.writeShutdown != shutdownNone {
		return 0, SSL_R_PROTOCOL_IS_SHUTDOWN
	}
	totalBytesWritten := c.unreportedBytesWritten
	if len(in) < totalBytesWritten {
		return 0, SSL_R_BAD_LENGTH
	}
	in = in[totalBytesWritten:]
	isEarlyDataWrite := c.InEarlyData() && c.hs.canEarlyWrite
	for {
		maxSendFragment := maxPlainLength
		if isEarlyDataWrite {
			h := c.hs
			if h.earlyDataWritten >= h.earlySession.ticketMaxEarlyData {
				c.unreportedBytesWritten = totalBytesWritten
				h.canEarlyWrite = false
				*outNeedsHandshake = true
				return 0, nil
			}
			maxSendFragment = int(min(uint32(maxSendFragment), h.earlySession.ticketMaxEarlyData-h.earlyDataWritten))
		}

		toWrite := min(maxSendFragment, len(in))
		bytesWritten, err := c.doTLSWrite(recordApplicationData, in[:toWrite])
		if err != nil {
			c.unreportedBytesWritten = totalBytesWritten
			return 0, err
		}
		totalBytesWritten += bytesWritten
		in = in[bytesWritten:]
		if isEarlyDataWrite {
			c.hs.earlyDataWritten += uint32(bytesWritten)
		}
		if len(in) == 0 || c.mode&SSL_MODE_ENABLE_PARTIAL_WRITE != 0 {
			c.unreportedBytesWritten = 0
			return totalBytesWritten, nil
		}
	}
}

// Keep the sealed record across retries. Unless the caller selected
// moving write buffers, a retry must start at the same address.
func (c *Conn) doTLSWrite(typ byte, in []byte) (int, error) {
	if len(c.pendingWrite) != 0 && (len(c.pendingWrite) > len(in) ||
		(c.mode&SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER == 0 && &c.pendingWrite[0] != &in[0]) ||
		c.pendingWriteType != typ) {
		return 0, SSL_R_BAD_WRITE_RETRY
	}

	if err := c.writeBufferFlush(); err != nil {
		return 0, err
	}
	if len(c.pendingWrite) > 0 {
		n := len(c.pendingWrite)
		c.pendingWrite = nil
		return n, nil
	}

	buf := &c.writeBuffer
	if len(in) > maxPlainLength || len(buf.data) != 0 {
		return 0, ERR_R_INTERNAL_ERROR
	}
	if err := c.flushPendingHSData(); err != nil {
		return 0, err
	}
	pendingFlight := c.pendingFlight[c.pendingFlightOffset:]
	maxOut := len(pendingFlight)
	if len(in) != 0 {
		maxCiphertextLen := len(in) + c.maxSealOverhead()
		if maxCiphertextLen < len(in) || maxOut+maxCiphertextLen < maxOut {
			return 0, ERR_R_OVERFLOW
		}
		maxOut += maxCiphertextLen
	}
	if maxOut == 0 {
		return 0, nil
	}
	if err := buf.ensureCap(maxOut); err != nil {
		return 0, err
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
			return 0, err
		}
		buf.didWrite(n)
	}

	c.keyUpdatePending = false
	if err := c.writeBufferFlush(); err != nil {
		if len(in) > 0 {
			c.pendingWrite = in
			c.pendingWriteType = typ
		}
		return 0, err
	}
	return len(in), nil
}

func (c *Conn) openAppData(outAlert *byte, in []byte) ([]byte, int, openRecordResult, error) {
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

func (c *Conn) openChangeCipherSpec(outAlert *byte, in []byte) (int, openRecordResult, error) {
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
func (c *Conn) sendAlert(level, desc byte) {
	_ = c.sendAlertImpl(level, desc)
}

func (c *Conn) sendAlertImpl(level, desc byte) error {
	if c.writeShutdown != shutdownNone {
		return SSL_R_PROTOCOL_IS_SHUTDOWN
	}
	if level == alertWarning && desc == SSL_AD_CLOSE_NOTIFY {
		c.writeShutdown = shutdownCloseNotify
	} else {
		c.writeShutdown = shutdownError
	}
	c.alertDispatch = true
	c.sendAlertBytes[0] = level
	c.sendAlertBytes[1] = desc
	if len(c.writeBuffer.data) == 0 {
		return c.dispatchAlert()
	}
	return SSL_R_BAD_WRITE_RETRY
}

func (c *Conn) dispatchAlert() error {
	if c.isQUIC() {
		if !c.quicMethod.SendAlert(c, c.quicWriteLevel, c.sendAlertBytes[1]) {
			return SSL_R_QUIC_INTERNAL_ERROR
		}
	} else {
		if _, err := c.doTLSWrite(recordAlert, c.sendAlertBytes[:]); err != nil {
			return err
		}
	}
	c.alertDispatch = false
	return nil
}
