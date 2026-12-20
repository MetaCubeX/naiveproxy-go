// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_write_queue.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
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
	stream        *Stream
}

type writeQueue struct {
	numQueuedCappedFrames int
	queues                [spdy.Highest + 1]base.CircularDeque[pendingWrite]
}

func (q *writeQueue) isEmpty() bool {
	for i := spdy.Throttled; i <= spdy.Highest; i++ {
		if !q.queues[i].Empty() {
			return false
		}
	}
	return true
}

func (q *writeQueue) enqueue(priority spdy.Priority, frameType decoder.FrameType, frameProducer spdy.BufferProducer, stream *Stream) {
	q.queues[priority].PushBack(pendingWrite{frameType: frameType, frameProducer: frameProducer, stream: stream})
	if isSpdyFrameTypeWriteCapped(frameType) {
		q.numQueuedCappedFrames++
	}
}

func (q *writeQueue) dequeue() (pendingWrite, bool) {
	for i := spdy.Highest; i >= spdy.Throttled; i-- {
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

func (q *writeQueue) removePendingWritesForStream(stream *Stream) {
	priority := stream.priority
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
	discardErasedBufferProducers(erasedBufferProducers)
}

func (q *writeQueue) removePendingWritesForStreamsAfter(lastGoodStreamID uint32) {
	var erasedBufferProducers []spdy.BufferProducer
	for i := spdy.Throttled; i <= spdy.Highest; i++ {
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
	discardErasedBufferProducers(erasedBufferProducers)
}

func (q *writeQueue) changePriorityOfWritesForStream(stream *Stream, oldPriority, newPriority spdy.Priority) {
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

func (q *writeQueue) clear() {
	var erasedBufferProducers []spdy.BufferProducer
	for i := spdy.Throttled; i <= spdy.Highest; i++ {
		for j := 0; j < q.queues[i].Size(); j++ {
			pendingWrite := q.queues[i].At(j)
			erasedBufferProducers = append(erasedBufferProducers, pendingWrite.frameProducer)
		}
		q.queues[i].Clear()
	}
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
