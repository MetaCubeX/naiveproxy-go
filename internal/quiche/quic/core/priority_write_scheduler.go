// Copyright (c) 2015 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/core/priority_write_scheduler.h in NaiveProxy v154.0.8037.49-5.

package core

import "github.com/metacubex/naiveproxy-go/internal/quiche/common"

// PriorityWriteScheduler<QuicStreamId, HttpStreamPriority>. HTTP/3 uses
// urgency as the priority index. StreamInfo stores a separate priority
// because the stream updates its own value before notifying the scheduler.
type priorityWriteScheduler struct {
	readyStreams  int
	priorityInfos [8]common.QuicheCircularDeque[*schedulerStreamInfo]
	streamInfos   map[uint32]*schedulerStreamInfo
}

type schedulerStreamInfo struct {
	priority HttpStreamPriority
	streamID uint32
	ready    bool
}

func (s *priorityWriteScheduler) registerStream(id uint32, priority HttpStreamPriority) {
	info := &schedulerStreamInfo{priority: priority, streamID: id}
	if s.streamInfos == nil {
		s.streamInfos = make(map[uint32]*schedulerStreamInfo)
	}
	if s.streamInfos[id] == nil {
		s.streamInfos[id] = info
	}
}

func (s *priorityWriteScheduler) unregisterStream(id uint32) {
	info := s.streamInfos[id]
	if info == nil {
		return
	}
	if info.ready {
		s.erase(&s.priorityInfos[info.priority.Urgency], info)
	}
	delete(s.streamInfos, id)
}

func (s *priorityWriteScheduler) updateStreamPriority(id uint32, priority HttpStreamPriority) {
	info := s.streamInfos[id]
	if info == nil {
		return
	}
	if info.priority == priority {
		return
	}
	if info.priority.Urgency != priority.Urgency && info.ready {
		s.erase(&s.priorityInfos[info.priority.Urgency], info)
		s.priorityInfos[priority.Urgency].PushBack(info)
		s.readyStreams++
	}
	info.priority = priority
}

func (s *priorityWriteScheduler) popNextReadyStreamAndPriority() (uint32, HttpStreamPriority) {
	for p := range s.priorityInfos {
		ready := &s.priorityInfos[p]
		if !ready.Empty() {
			info := *ready.Front()
			ready.PopFront()
			s.readyStreams--
			info.ready = false
			return info.streamID, info.priority
		}
	}
	return 0, HttpStreamPriority{Urgency: MaximumUrgency}
}

func (s *priorityWriteScheduler) shouldYield(id uint32) bool {
	info := s.streamInfos[id]
	if info == nil {
		return false
	}
	for p := int32(0); p < info.priority.Urgency; p++ {
		if !s.priorityInfos[p].Empty() {
			return true
		}
	}
	ready := &s.priorityInfos[info.priority.Urgency]
	if ready.Empty() || (*ready.Front()).streamID == id {
		return false
	}
	return true
}

func (s *priorityWriteScheduler) markStreamReady(id uint32, addToFront bool) {
	info := s.streamInfos[id]
	if info == nil {
		return
	}
	if info.ready {
		return
	}
	ready := &s.priorityInfos[info.priority.Urgency]
	if addToFront {
		ready.PushFront(info)
	} else {
		ready.PushBack(info)
	}
	s.readyStreams++
	info.ready = true
}

func (s *priorityWriteScheduler) hasReadyStreams() bool {
	return s.readyStreams > 0
}

func (s *priorityWriteScheduler) numReadyStreams() int {
	return s.readyStreams
}

func (s *priorityWriteScheduler) isStreamReady(id uint32) bool {
	info := s.streamInfos[id]
	if info == nil {
		return false
	}
	return info.ready
}

func (s *priorityWriteScheduler) erase(ready *common.QuicheCircularDeque[*schedulerStreamInfo], info *schedulerStreamInfo) bool {
	// std::remove followed by pop_back. Each StreamInfo occurs at most once.
	end := 0
	for i, n := 0, ready.Size(); i < n; i++ {
		if current := *ready.At(i); current != info {
			if i != end {
				*ready.At(end) = current
			}
			end++
		}
	}
	if end == ready.Size() {
		return false
	}
	ready.PopBack()
	s.readyStreams--
	return true
}
