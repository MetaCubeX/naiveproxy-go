// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Blocking adapters for independent transport peers.

package core

import (
	"context"
	"time"
)

// Only the raw echo and migration peers use a blocking reader. Keep all
// application data on the same PeekRegion/MarkConsumed path as HTTP/3.
type testStreamReader struct {
	stream   *Stream
	offset   uint64
	ready    chan struct{}
	deadline time.Time
}

func newTestStreamReader(st *Stream, timeout time.Duration) *testStreamReader {
	r := &testStreamReader{stream: st, ready: make(chan struct{}, 1), deadline: time.Now().Add(timeout)}
	st.session.mu.Lock()
	defer st.session.mu.Unlock()
	st.onDataAvailable = func() error {
		select {
		case r.ready <- struct{}{}:
		default:
		}
		return nil
	}
	return r
}

func (r *testStreamReader) Read(dst []byte) (int, error) {
	for {
		data, err := r.stream.PeekRegion(r.offset)
		if err != nil {
			return 0, err
		}
		if len(data) != 0 {
			n := copy(dst, data)
			r.offset += uint64(n)
			r.stream.MarkConsumed(uint64(n))
			return n, nil
		}
		timer := time.NewTimer(time.Until(r.deadline))
		select {
		case <-r.ready:
		case <-r.stream.session.done:
			timer.Stop()
			return 0, r.stream.session.Err()
		case <-timer.C:
			return 0, context.DeadlineExceeded
		}
		timer.Stop()
	}
}

func (st *Stream) CancelRead(code uint64) {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.readSideClosed {
		return
	}
	if !st.finReceived && !st.rstReceived {
		st.sendStopSending(resetErrorFromIETF(code))
	} else {
		st.cancelRead(code)
	}
	s.signal()
}

func (st *Stream) CancelWrite(code uint64) {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streamMap[st.id] != st {
		return
	}
	st.resetWriteSide(resetErrorFromIETF(code))
}

func (st *Stream) WriteErr() error {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := st.writeError(); err != nil {
		return err
	}
	return s.err
}

func (st *Stream) waitForTestState(ctx context.Context, ready func() bool) error {
	s := st.session
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		s.mu.Lock()
		ok := ready()
		s.mu.Unlock()
		if ok {
			return nil
		}
		select {
		case <-s.done:
			return s.Err()
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
