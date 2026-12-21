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
	st.session.onTestSequence(func() {
		st.onDataAvailable = func() error {
			select {
			case r.ready <- struct{}{}:
			default:
			}
			return nil
		}
	})
	return r
}

func (r *testStreamReader) Read(dst []byte) (int, error) {
	for {
		var n int
		var err error
		r.stream.session.onTestSequence(func() {
			var data []byte
			data, err = r.stream.PeekRegion(r.offset)
			if err == nil && len(data) != 0 {
				n = copy(dst, data)
				r.offset += uint64(n)
				r.stream.MarkConsumed(uint64(n))
			}
		})
		if err != nil || n != 0 || len(dst) == 0 {
			return n, err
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
	if s.streamMap[st.id] != st {
		return
	}
	st.resetWriteSide(resetErrorFromIETF(code))
}

func (st *Stream) WriteErr() error {
	return testResult(st.session, func() error {
		if err := st.writeError(); err != nil {
			return err
		}
		return st.session.err
	})
}

func (st *Stream) testWrite(data []byte, fin bool) error {
	return testResult(st.session, func() error { return st.WriteOrBufferData(data, fin) })
}

func (st *Stream) waitForTestState(ctx context.Context, ready func() bool) error {
	s := st.session
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if testResult(s, ready) {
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
