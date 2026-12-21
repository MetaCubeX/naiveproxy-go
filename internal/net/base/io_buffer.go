// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/io_buffer.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

import chromium "github.com/metacubex/naiveproxy-go/internal/base"

// DrainableIOBuffer borrows a prefix of an IOBuffer for a sequence of
// partial writes. The Go slice length is the constructor's size argument.
// Keeping the original view lets SetOffset rewind the buffer as well.
type DrainableIOBuffer struct {
	base []byte
	used int
}

// Data is the current IOBuffer::data() and size() view. Limit its
// capacity to the input span so callers cannot append past that prefix.
func (b *DrainableIOBuffer) Data() []byte {
	return b.base[b.used:]
}

func NewDrainableIOBuffer(data []byte) DrainableIOBuffer {
	return DrainableIOBuffer{base: data[:len(data):len(data)]}
}

func (b *DrainableIOBuffer) DidConsume(bytes int) {
	b.SetOffset(b.used + bytes)
}

func (b *DrainableIOBuffer) BytesRemaining() int { return len(b.Data()) }

func (b *DrainableIOBuffer) BytesConsumed() int { return b.used }

func (b *DrainableIOBuffer) SetOffset(bytes int) {
	chromium.Check(bytes >= 0, "negative DrainableIOBuffer offset")
	length := b.BytesRemaining() + b.used
	chromium.Check(bytes <= length, "DrainableIOBuffer offset exceeds length")
	b.used = bytes
	// Data forms the new subspan from base and used on access.
}

// GrowableIOBuffer keeps the logical capacity (the vector's size) separate
// from the backing allocation. Changing the offset only moves the I/O view.
type GrowableIOBuffer struct {
	realData []byte
	offset   int
}

func (b *GrowableIOBuffer) Capacity() int { return len(b.realData) }
func (b *GrowableIOBuffer) Offset() int   { return b.offset }

func (b *GrowableIOBuffer) SetCapacity(capacity int) {
	chromium.Check(capacity >= 0, "negative GrowableIOBuffer capacity")
	// Like vector::resize, preserve the prefix and zero any new bytes,
	// including when a previous shrink left room in the allocation.
	if capacity > len(b.realData) {
		b.realData = append(b.realData, make([]byte, capacity-len(b.realData))...)
	} else {
		b.realData = b.realData[:capacity]
	}
	if b.offset > capacity {
		b.SetOffset(capacity)
	}
	// Data forms the new subspan on access, even after a reallocation.
}

func (b *GrowableIOBuffer) SetOffset(offset int) {
	chromium.Check(offset >= 0, "invalid GrowableIOBuffer offset")
	chromium.Check(offset <= b.Capacity(), "invalid GrowableIOBuffer offset")
	b.offset = offset
}

func (b *GrowableIOBuffer) Data() []byte { return b.Everything()[b.offset:] }

func (b *GrowableIOBuffer) RemainingCapacity() int { return len(b.Data()) }

func (b *GrowableIOBuffer) Everything() []byte {
	return b.realData[:len(b.realData):len(b.realData)]
}

func (b *GrowableIOBuffer) SpanBeforeOffset() []byte {
	return b.realData[:b.offset:b.offset]
}
