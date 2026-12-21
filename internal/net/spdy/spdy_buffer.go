// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_buffer.{h,cc} in NaiveProxy v154.0.8037.49-5.

package spdy

import "github.com/metacubex/naiveproxy-go/internal/base"

const maxSpdyFrameSize = 0x00ffffff

func makeSpdySerializedFrame(data []byte) []byte {
	base.Check(len(data) != 0, "invalid SPDY buffer length")
	base.Check(len(data) <= maxSpdyFrameSize, "invalid SPDY buffer length")
	frameData := make([]byte, len(data))
	copy(frameData, data)
	return frameData
}

// Buffer owns a frame and keeps its unread range alive while another layer
// holds the slice returned by GetRemaining.
type Buffer struct {
	sharedFrame      []byte
	consumeCallbacks []ConsumeCallback
	offset           int
}

type ConsumeSource uint8

const (
	Consume ConsumeSource = iota
	Discard
)

type ConsumeCallback func(consumeSize int, consumeSource ConsumeSource)

// NewBufferFromFrame transfers an already owned frame to the buffer.
func NewBufferFromFrame(frame []byte) *Buffer {
	return &Buffer{sharedFrame: frame}
}

// NewBuffer copies the borrowed span before the next socket read.
func NewBuffer(data []byte) *Buffer {
	b := new(Buffer)
	b.sharedFrame = makeSpdySerializedFrame(data)
	return b
}

// Discard is the SpdyBuffer destructor. Every path that drops a partially
// consumed frame has to release its remaining flow-control credit.
func (b *Buffer) Discard() {
	if b.GetRemainingSize() > 0 {
		b.consumeHelper(b.GetRemainingSize(), Discard)
	}
}

func (b *Buffer) GetRemaining() []byte  { return b.sharedFrame[b.offset:] }
func (b *Buffer) GetRemainingSize() int { return len(b.sharedFrame) - b.offset }

func (b *Buffer) AddConsumeCallback(consumeCallback ConsumeCallback) {
	b.consumeCallbacks = append(b.consumeCallbacks, consumeCallback)
}

func (b *Buffer) Consume(consumeSize int) {
	b.consumeHelper(consumeSize, Consume)
}

// A retained slice keeps the frame alive for a socket Write, serving the
// same purpose as the ref-counted SharedFrameIOBuffer.
func (b *Buffer) GetIOBufferForRemainingData() []byte {
	return b.sharedFrame[b.offset:]
}

func (b *Buffer) consumeHelper(consumeSize int, consumeSource ConsumeSource) {
	b.offset += consumeSize
	// Snapshot the slice before invoking callbacks. AddConsumeCallback only
	// appends, so callbacks added during this pass wait for the next one.
	callbacks := b.consumeCallbacks
	for _, callback := range callbacks {
		callback(consumeSize, consumeSource)
	}
}
