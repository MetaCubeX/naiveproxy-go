// Copyright 2023 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/tools/naive/naive_padding_socket.cc in NaiveProxy v154.0.8037.49-5.

package naive

import (
	"io"
	"net"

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
	transportSocket net.Conn
	paddingType     paddingType
	direction       direction

	readUserBuf         []byte
	writeUserPayloadLen int
	writeBuf            netbase.DrainableIOBuffer

	framer  paddingFramer
	entropy io.Reader
}

func newPaddingSocket(transportSocket net.Conn, paddingType paddingType, direction direction) *paddingSocket {
	return &paddingSocket{
		transportSocket: transportSocket,
		paddingType:     paddingType,
		direction:       direction,
		framer:          paddingFramer{maxReadFrames: firstPaddings},
	}
}

func (c *paddingSocket) Close() error { return c.transportSocket.Close() }

func (c *paddingSocket) Read(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	switch c.paddingType {
	case paddingNone:
		return c.readNoPadding(buf)
	case paddingVariant1:
		if c.framer.numReadFrames < firstPaddings {
			return c.readPaddingV1(buf)
		}
		return c.readNoPadding(buf)
	default:
		return 0, netbase.ERR_INVALID_RESPONSE
	}
}

func (c *paddingSocket) readNoPadding(buf []byte) (int, error) {
	return c.transportSocket.Read(buf)
}

func (c *paddingSocket) readPaddingV1(buf []byte) (int, error) {
	bufLen := minInt(len(buf), maxBufferSize)
	c.readUserBuf = buf[:bufLen]
	rv, err := c.readPaddingV1Payload()
	c.readUserBuf = nil
	return rv, err
}

// The destination can be decoded in place. Its write cursor never
// overtakes the read cursor, even when the header straddles two reads.
func (c *paddingSocket) readPaddingV1Payload() (int, error) {
	for {
		rv, err := c.transportSocket.Read(c.readUserBuf)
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
func (c *paddingSocket) write(buf []byte) (int, error) {
	switch c.paddingType {
	case paddingNone:
		return c.writeNoPadding(buf)
	case paddingVariant1:
		if c.framer.numWrittenFrames < firstPaddings {
			return c.writePaddingV1(buf)
		}
		return c.writeNoPadding(buf)
	default:
		return 0, netbase.ERR_INVALID_RESPONSE
	}
}

func (c *paddingSocket) writeNoPadding(buf []byte) (int, error) {
	return c.transportSocket.Write(buf)
}

func (c *paddingSocket) writePaddingV1(buf []byte) (int, error) {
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
		rv, err := c.transportSocket.Write(c.writeBuf.Data()[:remaining])
		rv, err = writeResult(remaining, rv, err)
		if err != nil {
			return rv, err
		}
		c.writeBuf.DidConsume(rv)
	}
	return c.writeUserPayloadLen, nil
}

func (c *paddingSocket) CloseWrite() error {
	if writer, ok := c.transportSocket.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return netbase.ERR_NOT_IMPLEMENTED
}
