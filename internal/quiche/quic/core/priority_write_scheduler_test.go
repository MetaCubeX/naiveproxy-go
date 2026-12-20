package core

import (
	"errors"
	"testing"
)

func TestPrioritySchedulerRegistrationAndYield(t *testing.T) {
	var w writeBlockedList
	// The scheduler ignores callbacks that race ahead of registration or
	// arrive after destruction. Stream 0 is a valid HTTP request.
	w.addStream(0)
	w.updateStreamPriority(0, HttpStreamPriority{0, true})
	if w.isStreamBlocked(0) || w.shouldYield(0) || w.numBlockedStreams() != 0 {
		t.Fatal("unknown stream entered scheduler")
	}
	for _, id := range []uint32{0, 4, 8, 12, 16} {
		w.registerStream(id, false, HttpStreamPriority{3, false})
		w.addStream(id)
		w.addStream(id)
	}
	// Changing just incremental preserves the position at urgency 3.
	w.updateStreamPriority(0, HttpStreamPriority{3, true})
	if w.shouldYield(0) || !w.shouldYield(4) || w.numBlockedStreams() != 5 {
		t.Fatal("equal urgency ordering")
	}
	w.updateStreamPriority(12, HttpStreamPriority{1, true})
	w.updateStreamPriority(4, HttpStreamPriority{1, false})
	if !w.shouldYield(0) || w.shouldYield(12) || !w.shouldYield(4) {
		t.Fatal("reordered urgency queues")
	}
	w.registerStream(2, true, HttpStreamPriority{7, false})
	w.registerStream(6, true, HttpStreamPriority{1, false})
	w.addStream(6)
	w.addStream(2)
	if w.shouldYield(2) || !w.shouldYield(6) || !w.shouldYield(12) || w.numBlockedSpecialStreams() != 2 {
		t.Fatal("static streams must preserve registration order")
	}
	w.unregisterStream(2)
	w.unregisterStream(8)
	w.addStream(8)
	if w.numBlockedStreams() != 5 || w.numBlockedSpecialStreams() != 1 || w.isStreamBlocked(8) {
		t.Fatal("retained unregistered stream")
	}
	for _, id := range []uint32{6, 12, 4, 0, 16} {
		if got := w.popFront(); got != id || w.isStreamBlocked(id) {
			t.Fatal("pop", got, "want", id)
		}
	}
}

func TestPrioritySchedulerBatchThreshold(t *testing.T) {
	var w writeBlockedList
	for _, id := range []uint32{4, 8} {
		w.registerStream(id, false, HttpStreamPriority{3, true})
		w.addStream(id)
	}
	if w.popFront() != 4 {
		t.Fatal("first stream")
	}
	w.updateBytesForStream(4, 15999)
	w.addStream(4)
	if w.popFront() != 4 {
		t.Fatal("unfinished batch should remain at the front")
	}
	w.updateBytesForStream(4, 1)
	w.addStream(4)
	if w.popFront() != 8 || w.popFront() != 4 {
		t.Fatal("full batch should move to the back")
	}
}

func TestStreamPriorityChangeOrder(t *testing.T) {
	s := new(Session)
	oldPriority := HttpStreamPriority{DefaultUrgency, DefaultIncremental}
	st := &Stream{session: s, priority: oldPriority}
	s.registerStreamPriority(st.id, false, oldPriority)
	s.writeBlockedStreams.addStream(st.id)
	scheduler := &s.writeBlockedStreams.priorityWriteScheduler

	next := HttpStreamPriority{1, true}
	writeErr := errors.New("control stream closed")
	err := st.SetPriority(next, func(p HttpStreamPriority) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if p != next || st.priority != next || scheduler.streamInfos[st.id].priority != oldPriority {
			t.Fatal("PRIORITY_UPDATE must follow the stream change and precede the scheduler change")
		}
		return writeErr
	})
	if err != writeErr {
		t.Fatalf("priority write error = %v", err)
	}
	id, p := scheduler.popNextReadyStreamAndPriority()
	if id != st.id || p != next {
		t.Fatalf("scheduled stream %d priority %v", id, p)
	}
}
