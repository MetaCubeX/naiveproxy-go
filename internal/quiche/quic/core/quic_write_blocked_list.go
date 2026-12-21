// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_write_blocked_list.cc in NaiveProxy v154.0.8037.49-5.

package core

// quic_priority_respect_incremental and quic_disable_batch_write are
// both off in this build. Zero-initialization clears the batch arrays.
type writeBlockedList struct {
	priorityWriteScheduler priorityWriteScheduler
	batchWriteStreamID     [8]uint32
	bytesLeftForBatchWrite [8]uint
	lastPriorityPopped     uint8
	staticStreamCollection staticStreamCollection
}

func (w *writeBlockedList) hasWriteBlockedSpecialStream() bool {
	return w.numBlockedSpecialStreams() > 0
}

func (w *writeBlockedList) hasWriteBlockedDataStreams() bool {
	return w.priorityWriteScheduler.hasReadyStreams()
}

func (w *writeBlockedList) numBlockedSpecialStreams() int {
	return w.staticStreamCollection.numBlocked
}

func (w *writeBlockedList) numBlockedStreams() int {
	return w.numBlockedSpecialStreams() + w.priorityWriteScheduler.numReadyStreams()
}

func (w *writeBlockedList) shouldYield(id uint32) bool {
	for _, st := range w.staticStreamCollection.streams {
		if st.id == id {
			return false
		}
		if st.isBlocked {
			return true
		}
	}
	return w.priorityWriteScheduler.shouldYield(id)
}

func (w *writeBlockedList) popFront() uint32 {
	if id, ok := w.staticStreamCollection.unblockFirstBlocked(); ok {
		return id
	}
	id, priority := w.priorityWriteScheduler.popNextReadyStreamAndPriority()
	urgency := priority.Urgency
	w.lastPriorityPopped = uint8(urgency)
	if !w.priorityWriteScheduler.hasReadyStreams() {
		w.batchWriteStreamID[urgency] = 0
	} else if w.batchWriteStreamID[urgency] != id {
		w.batchWriteStreamID[urgency] = id
		w.bytesLeftForBatchWrite[urgency] = 16000
	}
	return id
}

func (w *writeBlockedList) registerStream(id uint32, isStaticStream bool, priority HttpStreamPriority) {
	if isStaticStream {
		w.staticStreamCollection.register(id)
		return
	}
	w.priorityWriteScheduler.registerStream(id, priority)
}

func (w *writeBlockedList) unregisterStream(id uint32) {
	if w.staticStreamCollection.unregister(id) {
		return
	}
	w.priorityWriteScheduler.unregisterStream(id)
}

func (w *writeBlockedList) updateStreamPriority(id uint32, priority HttpStreamPriority) {
	w.priorityWriteScheduler.updateStreamPriority(id, priority)
}

func (w *writeBlockedList) updateBytesForStream(id uint32, bytes uint) {
	p := w.lastPriorityPopped
	if w.batchWriteStreamID[p] == id {
		if bytes > w.bytesLeftForBatchWrite[p] {
			bytes = w.bytesLeftForBatchWrite[p]
		}
		w.bytesLeftForBatchWrite[p] -= bytes
	}
}

func (w *writeBlockedList) addStream(id uint32) {
	if w.staticStreamCollection.setBlocked(id) {
		return
	}
	// quic_priority_respect_incremental and quic_disable_batch_write
	// are both off in the proxy.
	p := w.lastPriorityPopped
	pushFront := id == w.batchWriteStreamID[p] && w.bytesLeftForBatchWrite[p] > 0
	w.priorityWriteScheduler.markStreamReady(id, pushFront)
}

func (w *writeBlockedList) isStreamBlocked(id uint32) bool {
	for _, st := range w.staticStreamCollection.streams {
		if st.id == id {
			return st.isBlocked
		}
	}
	return w.priorityWriteScheduler.isStreamReady(id)
}

type streamIDBlockedPair struct {
	id        uint32
	isBlocked bool
}

type staticStreamCollection struct {
	numBlocked int
	streams    []streamIDBlockedPair
}

func (c *staticStreamCollection) register(id uint32) {
	c.streams = append(c.streams, streamIDBlockedPair{id: id})
}

func (c *staticStreamCollection) unregister(id uint32) bool {
	for i, st := range c.streams {
		if st.id == id {
			if st.isBlocked {
				c.numBlocked--
			}
			c.streams = append(c.streams[:i], c.streams[i+1:]...)
			return true
		}
	}
	return false
}

func (c *staticStreamCollection) setBlocked(id uint32) bool {
	for i := range c.streams {
		st := &c.streams[i]
		if st.id == id {
			if !st.isBlocked {
				st.isBlocked = true
				c.numBlocked++
			}
			return true
		}
	}
	return false
}

func (c *staticStreamCollection) unblockFirstBlocked() (uint32, bool) {
	for i := range c.streams {
		st := &c.streams[i]
		if st.isBlocked {
			c.numBlocked--
			st.isBlocked = false
			return st.id, true
		}
	}
	return 0, false
}
