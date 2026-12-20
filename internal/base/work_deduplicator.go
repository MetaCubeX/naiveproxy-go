// Copyright 2019 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/sequence_manager/work_deduplicator.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

import "sync/atomic"

const (
	inDoWorkFlag int32 = 1 << iota
	pendingDoWorkFlag
	boundFlag
)

const (
	idle          = boundFlag
	doWorkPending = boundFlag | pendingDoWorkFlag
	inDoWork      = boundFlag | inDoWorkFlag
)

type workDeduplicator struct {
	state atomic.Int32
}

func (d *workDeduplicator) bindToCurrentThread() bool {
	previousFlags := d.setFlag(boundFlag)
	return previousFlags&pendingDoWorkFlag != 0
}

func (d *workDeduplicator) onWorkRequested() bool {
	return d.setFlag(pendingDoWorkFlag) == idle
}

func (d *workDeduplicator) onDelayedWorkRequested() bool {
	return d.state.Load() == idle
}

func (d *workDeduplicator) onWorkStarted() {
	d.state.Store(inDoWork)
}

func (d *workDeduplicator) willCheckForMoreWork() {
	d.state.Store(inDoWork)
}

func (d *workDeduplicator) didCheckForMoreWork(nextTaskIsImmediate bool) bool {
	if nextTaskIsImmediate {
		d.state.Store(doWorkPending)
		return true
	}
	// A host completion posted after the queue check relies on us to
	// request a continuation instead of letting the pump go to sleep.
	for {
		state := d.state.Load()
		if d.state.CompareAndSwap(state, state&^inDoWorkFlag) {
			return state&pendingDoWorkFlag != 0
		}
	}
}

// Go 1.20 has no atomic fetch_or.
func (d *workDeduplicator) setFlag(flag int32) int32 {
	for {
		state := d.state.Load()
		if state&flag != 0 || d.state.CompareAndSwap(state, state|flag) {
			return state
		}
	}
}
