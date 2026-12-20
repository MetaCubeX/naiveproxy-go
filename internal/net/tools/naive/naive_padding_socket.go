// Copyright 2023 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/tools/naive/naive_padding_socket.cc in NaiveProxy v154.0.8037.49-5.

package naive

import (
	"io"

	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
)

const (
	maxBufferSize = 64 * 1024
	firstPaddings = 8
)

// NaiveConnection has one reader and one writer. Their framer state is
// independent. Keep the raw transport private so Write cannot bypass padding.
type paddingSocket struct {
	transportSocket             netbase.StreamSocket
	readCallback, writeCallback func(int, error)
	writeSize                   int
	paddingType                 paddingType
	direction                   direction

	readUserBuf         []byte
	writeUserPayloadLen int
	writeBuf            netbase.DrainableIOBuffer

	framer  paddingFramer
	entropy io.Reader
}

func newPaddingSocket(transportSocket netbase.StreamSocket, paddingType paddingType, direction direction) *paddingSocket {
	return &paddingSocket{
		transportSocket: transportSocket,
		paddingType:     paddingType,
		direction:       direction,
		framer:          paddingFramer{maxReadFrames: firstPaddings},
	}
}

func (c *paddingSocket) Close() error {
	c.cancelPendingIO()
	return c.transportSocket.Close()
}

func (c *paddingSocket) cancelPendingIO() {
	c.readCallback, c.writeCallback = nil, nil
	c.readUserBuf = nil
	c.writeBuf = netbase.DrainableIOBuffer{}
}

func (c *paddingSocket) Read(buf []byte, callback func(int, error)) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	switch c.paddingType {
	case paddingNone:
		return c.readNoPadding(buf, callback)
	case paddingVariant1:
		if c.framer.numReadFrames < firstPaddings {
			return c.readPaddingV1(buf, callback)
		}
		return c.readNoPadding(buf, callback)
	default:
		return 0, netbase.ERR_INVALID_RESPONSE
	}
}

func (c *paddingSocket) readNoPadding(buf []byte, callback func(int, error)) (int, error) {
	return c.transportSocket.ReadAsync(buf, callback)
}

func (c *paddingSocket) readPaddingV1(buf []byte, callback func(int, error)) (int, error) {
	bufLen := minInt(len(buf), maxBufferSize)
	c.readUserBuf = buf[:bufLen]
	rv, err := c.readPaddingV1Payload()
	if err == netbase.ERR_IO_PENDING {
		c.readCallback = callback
		return rv, err
	}
	c.readUserBuf = nil
	return rv, err
}

func (c *paddingSocket) onReadPaddingV1Complete(n int, err error) {
	if c.readCallback == nil {
		return
	}
	if n > 0 {
		n = c.framer.read(c.readUserBuf[:n], c.readUserBuf)
		if n == 0 && err == nil {
			n, err = c.readPaddingV1Payload()
			if err == netbase.ERR_IO_PENDING {
				return
			}
		}
	}
	c.readUserBuf = nil
	callback := c.readCallback
	c.readCallback = nil
	callback(n, err)
}

// The destination can be decoded in place. Its write cursor never
// overtakes the read cursor, even when the header straddles two reads.
func (c *paddingSocket) readPaddingV1Payload() (int, error) {
	for {
		rv, err := c.transportSocket.ReadAsync(c.readUserBuf, c.onReadPaddingV1Complete)
		if rv <= 0 {
			return rv, err
		}
		rv = c.framer.read(c.readUserBuf[:rv], c.readUserBuf)
		if rv > 0 || err != nil {
			return rv, err
		}
	}
}

// Write returns the number of payload bytes consumed by one frame.
func (c *paddingSocket) Write(buf []byte, callback func(int, error)) (int, error) {
	switch c.paddingType {
	case paddingNone:
		return c.writeNoPadding(buf, callback)
	case paddingVariant1:
		if c.framer.numWrittenFrames < firstPaddings {
			return c.writePaddingV1(buf, callback)
		}
		return c.writeNoPadding(buf, callback)
	default:
		return 0, netbase.ERR_INVALID_RESPONSE
	}
}

func (c *paddingSocket) writeNoPadding(buf []byte, callback func(int, error)) (int, error) {
	return c.transportSocket.WriteAsync(buf, callback)
}

func (c *paddingSocket) writePaddingV1(buf []byte, callback func(int, error)) (int, error) {
	var paddingSize int
	var err error
	if c.direction == serverSide {
		if len(buf) < 100 {
			paddingSize, err = base.RandIntInclusive(c.entropy, maxPaddingSize-len(buf), maxPaddingSize)
		} else {
			paddingSize, err = base.RandIntInclusive(c.entropy, 0, maxPaddingSize)
		}
	} else {
		paddingSize, err = base.RandIntInclusive(c.entropy, 0, maxPaddingSize)
	}
	if err != nil {
		return 0, err
	}

	// Reserve only the bytes the framer can use in a 64 KiB buffer.
	padded := make([]byte, minInt(len(buf)+frameHeaderSize+paddingSize, maxBufferSize))
	var writeBufLen int
	writeBufLen, c.writeUserPayloadLen = c.framer.write(buf, paddingSize, padded)
	c.writeBuf = netbase.NewDrainableIOBuffer(padded[:writeBufLen])

	rv, err := c.writePaddingV1Drain()
	if err == netbase.ERR_IO_PENDING {
		c.writeCallback = callback
		return 0, err
	}
	return c.finishPaddingWrite(rv, err)
}

func (c *paddingSocket) onWritePaddingV1Complete(n int, err error) {
	if c.writeCallback == nil {
		return
	}
	n, err = writeResult(c.writeSize, n, err)
	if err == nil {
		c.writeBuf.DidConsume(n)
		n, err = c.writePaddingV1Drain()
		if err == netbase.ERR_IO_PENDING {
			return
		}
	}
	n, err = c.finishPaddingWrite(n, err)
	callback := c.writeCallback
	c.writeCallback = nil
	callback(n, err)
}

func (c *paddingSocket) finishPaddingWrite(rv int, err error) (int, error) {
	if err != nil {
		rv = writtenPayload(c.writeBuf.BytesConsumed()+rv, c.writeUserPayloadLen)
	}
	c.writeBuf = netbase.DrainableIOBuffer{}
	c.writeUserPayloadLen = 0
	return rv, err
}

func (c *paddingSocket) writePaddingV1Drain() (int, error) {
	for c.writeBuf.BytesRemaining() > 0 {
		remaining := c.writeBuf.BytesRemaining()
		if c.direction == serverSide && c.writeUserPayloadLen > 200 && c.writeUserPayloadLen < 1024 {
			size, err := base.RandIntInclusive(c.entropy, 100, 200)
			if err != nil {
				return 0, err
			}
			remaining = minInt(remaining, size)
		}
		rv, err := c.transportSocket.WriteAsync(c.writeBuf.Data()[:remaining], c.onWritePaddingV1Complete)
		if err == netbase.ERR_IO_PENDING {
			c.writeSize = remaining
			return 0, err
		}
		rv, err = writeResult(remaining, rv, err)
		if err != nil {
			return rv, err
		}
		c.writeBuf.DidConsume(rv)
	}
	return c.writeUserPayloadLen, nil
}
