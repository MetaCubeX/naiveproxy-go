// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_buffer_producer.{h,cc} in NaiveProxy v154.0.8037.49-5.

package spdy

// BufferProducer supplies a frame once, at the point the session starts
// writing. Discard models C++ destruction before ProduceBuffer was called.
type BufferProducer interface {
	ProduceBuffer() *Buffer
	Discard()
}

type SimpleBufferProducer struct {
	buffer *Buffer
}

func NewSimpleBufferProducer(buffer *Buffer) *SimpleBufferProducer {
	return &SimpleBufferProducer{buffer: buffer}
}

func (p *SimpleBufferProducer) ProduceBuffer() *Buffer {
	buffer := p.buffer
	p.buffer = nil
	return buffer
}

func (p *SimpleBufferProducer) Discard() {
	if p.buffer != nil {
		buffer := p.ProduceBuffer()
		buffer.Discard()
	}
}
