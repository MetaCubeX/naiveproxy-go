// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_write_queue.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

func isSpdyFrameTypeWriteCapped(frameType decoder.FrameType) bool {
	return frameType == decoder.RstStream ||
		frameType == decoder.Settings ||
		frameType == decoder.WindowUpdate ||
		frameType == decoder.Ping ||
		frameType == decoder.GoAway
}

type pendingWrite struct {
	frameType     decoder.FrameType
	frameProducer spdy.BufferProducer
	stream        *spdyStream
}

type spdyWriteQueue struct {
	// Discarding a buffer can enqueue another write. Allow it only after
	// the last queue iterator has been released.
	removingWrites        bool
	numQueuedCappedFrames int
	queues                [netbase.NumPriorities]base.CircularDeque[pendingWrite]
}

func (q *spdyWriteQueue) isEmpty() bool {
	for i := netbase.MinimumPriority; i <= netbase.MaximumPriority; i++ {
		if !q.queues[i].Empty() {
			return false
		}
	}
	return true
}

func (q *spdyWriteQueue) enqueue(priority netbase.RequestPriority, frameType decoder.FrameType, frameProducer spdy.BufferProducer, stream *spdyStream) {
	base.Check(!q.removingWrites, "SpdyWriteQueue mutation during removal")
	base.Check(priority >= netbase.MinimumPriority, "invalid write priority")
	base.Check(priority <= netbase.MaximumPriority, "invalid write priority")
	q.queues[priority].PushBack(pendingWrite{frameType: frameType, frameProducer: frameProducer, stream: stream})
	if isSpdyFrameTypeWriteCapped(frameType) {
		q.numQueuedCappedFrames++
	}
}

func (q *spdyWriteQueue) dequeue() (pendingWrite, bool) {
	base.Check(!q.removingWrites, "SpdyWriteQueue mutation during removal")
	for i := netbase.MaximumPriority; i >= netbase.MinimumPriority; i-- {
		if !q.queues[i].Empty() {
			pendingWrite := q.queues[i].Front()
			q.queues[i].PopFront()
			if isSpdyFrameTypeWriteCapped(pendingWrite.frameType) {
				q.numQueuedCappedFrames--
			}
			return pendingWrite, true
		}
	}
	return pendingWrite{}, false
}

func (q *spdyWriteQueue) removePendingWritesForStream(stream *spdyStream) {
	base.Check(!q.removingWrites, "SpdyWriteQueue mutation during removal")
	q.removingWrites = true
	priority := stream.priority
	base.Check(priority >= netbase.MinimumPriority, "invalid write priority")
	base.Check(priority <= netbase.MaximumPriority, "invalid write priority")
	var erasedBufferProducers []spdy.BufferProducer
	queue := &q.queues[priority]
	for i := 0; i < queue.Size(); {
		w := queue.At(i)
		if w.stream == stream {
			if isSpdyFrameTypeWriteCapped(w.frameType) {
				q.numQueuedCappedFrames--
			}
			erasedBufferProducers = append(erasedBufferProducers, w.frameProducer)
			queue.Erase(i)
		} else {
			i++
		}
	}
	q.removingWrites = false
	discardErasedBufferProducers(erasedBufferProducers)
}

func (q *spdyWriteQueue) removePendingWritesForStreamsAfter(lastGoodStreamID uint32) {
	base.Check(!q.removingWrites, "SpdyWriteQueue mutation during removal")
	q.removingWrites = true
	var erasedBufferProducers []spdy.BufferProducer
	for i := netbase.MinimumPriority; i <= netbase.MaximumPriority; i++ {
		queue := &q.queues[i]
		for j := 0; j < queue.Size(); {
			w := queue.At(j)
			if w.stream != nil && (w.stream.streamID > lastGoodStreamID || w.stream.streamID == 0) {
				if isSpdyFrameTypeWriteCapped(w.frameType) {
					q.numQueuedCappedFrames--
				}
				erasedBufferProducers = append(erasedBufferProducers, w.frameProducer)
				queue.Erase(j)
			} else {
				j++
			}
		}
	}
	q.removingWrites = false
	discardErasedBufferProducers(erasedBufferProducers)
}

func (q *spdyWriteQueue) changePriorityOfWritesForStream(stream *spdyStream, oldPriority, newPriority netbase.RequestPriority) {
	base.Check(!q.removingWrites, "SpdyWriteQueue mutation during removal")
	oldQueue := &q.queues[oldPriority]
	newQueue := &q.queues[newPriority]
	for i := 0; i < oldQueue.Size(); {
		w := oldQueue.At(i)
		if w.stream == stream {
			newQueue.PushBack(w)
			oldQueue.Erase(i)
		} else {
			i++
		}
	}
}

func (q *spdyWriteQueue) clear() {
	base.Check(!q.removingWrites, "SpdyWriteQueue mutation during removal")
	q.removingWrites = true
	var erasedBufferProducers []spdy.BufferProducer
	for i := netbase.MinimumPriority; i <= netbase.MaximumPriority; i++ {
		for j := 0; j < q.queues[i].Size(); j++ {
			pendingWrite := q.queues[i].At(j)
			erasedBufferProducers = append(erasedBufferProducers, pendingWrite.frameProducer)
		}
		q.queues[i].Clear()
	}
	q.removingWrites = false
	q.numQueuedCappedFrames = 0
	discardErasedBufferProducers(erasedBufferProducers)
}

// Destroy the local vector in libc++ order after all queues are stable.
// Discard can return flow control credit and synchronously enqueue a write.
func discardErasedBufferProducers(erasedBufferProducers []spdy.BufferProducer) {
	for i := len(erasedBufferProducers) - 1; i >= 0; i-- {
		erasedBufferProducers[i].Discard()
	}
}
