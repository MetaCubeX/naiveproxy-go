// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_read_queue.cc in NaiveProxy v154.0.8037.49-5.

package spdy

import "github.com/metacubex/naiveproxy-go/internal/base"

type ReadQueue struct {
	queue     base.CircularDeque[*Buffer]
	totalSize int
}

func (q *ReadQueue) IsEmpty() bool  { return q.queue.Empty() }
func (q *ReadQueue) TotalSize() int { return q.totalSize }

func (q *ReadQueue) Enqueue(buffer *Buffer) {
	q.totalSize += buffer.GetRemainingSize()
	q.queue.PushBack(buffer)
}

func (q *ReadQueue) Dequeue(out []byte) int {
	bytesCopied := 0
	toDiscard := make([]*Buffer, 0, 4)
	toConsume := 0
	for !q.queue.Empty() && len(out) != 0 {
		buffer := q.queue.Front()
		bytesToCopy := len(out)
		if bytesToCopy > buffer.GetRemainingSize() {
			bytesToCopy = buffer.GetRemainingSize()
		}
		copy(out[:bytesToCopy], buffer.GetRemaining()[:bytesToCopy])
		out = out[bytesToCopy:]
		bytesCopied += bytesToCopy
		if bytesToCopy == buffer.GetRemainingSize() {
			toDiscard = append(toDiscard, buffer)
			q.queue.PopFront()
		} else {
			toConsume = bytesToCopy
			break
		}
	}
	q.totalSize -= bytesCopied
	if toConsume != 0 {
		q.queue.Front().Consume(toConsume)
	}
	// libc++ destroys the local vector in reverse order, after Consume on
	// the partial buffer. The callbacks can synchronously close the stream.
	for i := len(toDiscard) - 1; i >= 0; i-- {
		toDiscard[i].Discard()
	}
	return bytesCopied
}

func (q *ReadQueue) Clear() {
	// circular_deque::clear destroys its elements in queue order.
	for i := 0; i < q.queue.Size(); i++ {
		q.queue.At(i).Discard()
	}
	q.queue.Clear()
	q.totalSize = 0
}
