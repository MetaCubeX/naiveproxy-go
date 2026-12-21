// Copyright 2023 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/tools/naive/naive_padding_framer.cc in NaiveProxy v154.0.8037.49-5.

package naive

import (
	"math"

	"github.com/metacubex/naiveproxy-go/internal/base"
)

type readState uint8

const (
	payloadLength1 readState = iota
	payloadLength2
	paddingLength1
	payload
	padding
)

const (
	maxPaddingSize  = 255
	frameHeaderSize = 3
)

// The Go 1.20 baseline has no built-in min.
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

type paddingFramer struct {
	maxReadFrames                        int
	state                                readState
	readPayloadLength, readPaddingLength int
	numReadFrames, numWrittenFrames      int
}

// read permits in-place decoding. The write cursor never passes the read
// cursor, and Go copy handles overlapping ranges. The transition through
// kPadding for zero padding is made on the next nonempty input.
func (f *paddingFramer) read(padded, payloadBuf []byte) int {
	base.Check(len(payloadBuf) >= len(padded), "short payload buffer")
	writePtr := 0
	for len(padded) > 0 {
		switch f.state {
		case payloadLength1:
			if f.maxReadFrames >= 0 && f.numReadFrames >= f.maxReadFrames {
				writePtr += copy(payloadBuf[writePtr:], padded)
				padded = padded[len(padded):]
				break
			}
			f.readPayloadLength = int(padded[0])
			padded = padded[1:]
			f.state = payloadLength2
		case payloadLength2:
			f.readPayloadLength = f.readPayloadLength*256 + int(padded[0])
			padded = padded[1:]
			f.state = paddingLength1
		case paddingLength1:
			f.readPaddingLength = int(padded[0])
			padded = padded[1:]
			f.state = payload
		case payload:
			copySize := minInt(f.readPayloadLength, len(padded))
			f.readPayloadLength -= copySize
			if f.readPayloadLength == 0 {
				f.state = padding
			}
			writePtr += copy(payloadBuf[writePtr:], padded[:copySize])
			padded = padded[copySize:]
		case padding:
			copySize := minInt(f.readPaddingLength, len(padded))
			f.readPaddingLength -= copySize
			if f.readPaddingLength == 0 {
				if f.numReadFrames < math.MaxInt32-1 {
					f.numReadFrames++
				}
				f.state = payloadLength1
			}
			padded = padded[copySize:]
		}
	}
	return writePtr
}

func (f *paddingFramer) write(payloadBuf []byte, paddingSize int, padded []byte) (paddedBufLen, payloadConsumedLen int) {
	base.Check(paddingSize <= maxPaddingSize, "invalid padding size")
	base.Check(paddingSize >= 0, "invalid padding size")

	payloadConsumedLen = minInt(len(payloadBuf), len(padded)-frameHeaderSize-paddingSize)
	paddedBufLen = frameHeaderSize + payloadConsumedLen + paddingSize

	padded[0] = byte(payloadConsumedLen / 256)
	padded[1] = byte(payloadConsumedLen % 256)
	padded[2] = byte(paddingSize)
	copy(padded[frameHeaderSize:], payloadBuf[:payloadConsumedLen])
	for i := frameHeaderSize + payloadConsumedLen; i < paddedBufLen; i++ {
		padded[i] = 0
	}

	if f.numWrittenFrames < math.MaxInt32-1 {
		f.numWrittenFrames++
	}
	return paddedBufLen, payloadConsumedLen
}
