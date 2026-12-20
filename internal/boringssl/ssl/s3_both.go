// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/s3_both.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"errors"
	"io"
	"math"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/buf"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

type message struct {
	typ  byte
	body bs.CBS
	raw  []byte
}

func (c *connection) addRecordToFlight(typ byte, in []byte) error {
	maxOut := len(in) + c.maxSealOverhead()
	newCap := len(c.pendingFlight) + maxOut
	if maxOut < len(in) || newCap < maxOut {
		return ERR_R_OVERFLOW
	}
	if !buf.Reserve(&c.pendingFlight, newCap) {
		return errors.New("TLS: could not reserve TLS flight")
	}
	start := len(c.pendingFlight)
	n, err := c.sealRecord(c.pendingFlight[start:newCap], typ, in)
	if err != nil {
		return err
	}
	c.pendingFlight = c.pendingFlight[:start+n]
	return nil
}

func initMessage(cbb, body *bs.CBB, typ byte) bool {
	if !cbb.Init(64) || !cbb.AddU8(typ) || !cbb.AddU24LengthPrefixed(body) {
		cbb.Cleanup()
		return false
	}
	return true
}

func (c *connection) finishAndAddMessage(cbb *bs.CBB) error {
	var msg []byte
	if !cbb.FinishArray(&msg) {
		return errors.New("TLS: could not finish TLS message")
	}
	return c.addMessage(msg)
}

func (c *connection) addMessage(msg []byte) error {
	rest := msg
	if !c.isQUIC() && c.writeAEAD.isNull() {
		for len(rest) > 0 {
			n := len(rest)
			if n > maxPlainLength {
				n = maxPlainLength
			}
			chunk := rest[:n]
			rest = rest[n:]
			if err := c.addRecordToFlight(recordHandshake, chunk); err != nil {
				return err
			}
		}
	} else {
		for len(rest) > 0 {
			if len(c.pendingHSData) >= maxPlainLength {
				if err := c.flushPendingHSData(); err != nil {
					return err
				}
			}
			n := maxPlainLength - len(c.pendingHSData)
			if n > len(rest) {
				n = len(rest)
			}
			chunk := rest[:n]
			rest = rest[n:]
			if !buf.Append(&c.pendingHSData, chunk) {
				return errors.New("TLS: could not append TLS handshake data")
			}
		}
	}
	if c.hs != nil && !c.hs.transcript.update(msg) {
		return ERR_R_INTERNAL_ERROR
	}
	return nil
}

func (c *connection) flushPendingHSData() error {
	if len(c.pendingHSData) == 0 {
		return nil
	}
	data := c.pendingHSData
	c.pendingHSData = nil
	if c.isQUIC() {
		if err := c.quic.AddHandshakeData(c.writeLevel, data); err != nil {
			return errors.Join(err, SSL_R_QUIC_INTERNAL_ERROR)
		}
		return nil
	}
	return c.addRecordToFlight(recordHandshake, data)
}

func (c *connection) addChangeCipherSpec() error {
	if c.isQUIC() {
		return nil
	}
	if err := c.flushPendingHSData(); err != nil {
		return err
	}
	return c.addRecordToFlight(recordChangeCipherSpec, []byte{1})
}

func (c *connection) flush() error {
	if err := c.flushPendingHSData(); err != nil {
		return err
	}
	if c.isQUIC() {
		if c.writeShutdown.Load() != shutdownNone {
			return SSL_R_PROTOCOL_IS_SHUTDOWN
		}
		if err := c.quic.FlushFlight(); err != nil {
			return errors.Join(err, SSL_R_QUIC_INTERNAL_ERROR)
		}
	}
	if c.pendingFlight == nil {
		return nil
	}
	if c.writeShutdown.Load() != shutdownNone {
		return SSL_R_PROTOCOL_IS_SHUTDOWN
	}
	if uint64(len(c.pendingFlight)) > math.MaxUint32 {
		return ERR_R_INTERNAL_ERROR
	}
	if len(c.writeBuffer.data) > 0 {
		if err := c.writeBufferFlush(); err != nil {
			return err
		}
	}
	if c.transport == nil {
		return SSL_R_BIO_NOT_SET
	}
	for c.pendingFlightOffset < uint32(len(c.pendingFlight)) {
		p := c.pendingFlight[c.pendingFlightOffset:]
		n, err := c.transport.Write(p[:len(p):len(p)])
		// net.Conn may return a written prefix together with an error.
		c.pendingFlightOffset += uint32(n)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	// SocketBIOAdapter implements BIO_CTRL_FLUSH as a no-op.
	c.pendingFlight = nil
	c.pendingFlightOffset = 0
	return nil
}

func (c *connection) parseMessage() (m message, needed int, ok bool) {
	var cbs bs.CBS
	cbs.Init(c.hsBuf)
	var n uint32
	if !cbs.GetU8(&m.typ) || !cbs.GetU24(&n) {
		return m, 4, false
	}
	if !cbs.GetBytes(&m.body, int(n)) {
		return m, 4 + int(n), false
	}
	m.raw = c.hsBuf[: 4+n : 4+n]
	return m, len(m.raw), true
}

func (c *connection) getMessage() (message, bool) {
	msg, _, ok := c.parseMessage()
	if !ok {
		return msg, false
	}
	if !c.hasMessage {
		c.hasMessage = true
	}
	return msg, true
}

func (c *connection) canAcceptHandshakeData(outAlert *byte) error {
	_, needed, ok := c.parseMessage()
	if ok {
		*outAlert = SSL_AD_INTERNAL_ERROR
		return fail(*outAlert, ERR_R_INTERNAL_ERROR)
	}
	if needed > 4+c.maxHandshakeMessageLen() {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return fail(*outAlert, SSL_R_EXCESSIVE_MESSAGE_SIZE)
	}
	return nil
}

func (c *connection) hasUnprocessedHandshakeData() bool {
	msgLen := 0
	if c.hasMessage {
		if msg, _, ok := c.parseMessage(); ok {
			msgLen = len(msg.raw)
		}
	}
	return len(c.hsBuf) > msgLen
}

func (c *connection) appendHandshakeData(data []byte) bool {
	return buf.Append(&c.hsBuf, data)
}

func (c *connection) openHandshake(outAlert *byte, in []byte) (int, openRecordResult, error) {
	typ, body, consumed, ret, err := c.openRecord(outAlert, in)
	if ret != openRecordSuccess {
		return consumed, ret, err
	}
	if typ != recordHandshake {
		*outAlert = SSL_AD_UNEXPECTED_MESSAGE
		return consumed, openRecordError, fail(*outAlert, SSL_R_UNEXPECTED_RECORD)
	}
	if !c.appendHandshakeData(body) {
		*outAlert = SSL_AD_INTERNAL_ERROR
		return consumed, openRecordError, fail(*outAlert, errors.New("could not append TLS handshake data"))
	}
	return consumed, openRecordSuccess, nil
}

func (c *connection) nextMessage() {
	msg, ok := c.getMessage()
	if !ok {
		panic("TLS: nextMessage without a complete message")
	}
	n := copy(c.hsBuf, c.hsBuf[len(msg.raw):])
	c.hsBuf = c.hsBuf[:n]
	c.hasMessage = false
	if !c.InInit() && len(c.hsBuf) == 0 {
		c.hsBuf = nil
	}
}
