// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Blocking adapters for independent transport peers.

package core

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"
)

type StreamError struct {
	ID, Code uint64
	Remote   bool
}

func (e *StreamError) Error() string {
	who := "local"
	if e.Remote {
		who = "peer"
	}
	return fmt.Sprintf("quic: %s stream %d reset %#x", who, e.ID, e.Code)
}

// The transport-only peer tests use Go read results. The HTTP/3 decoder
// consumes views directly, with FIN and RESET reported by the sequencer.
func (st *Stream) peekTestRegion(offset uint64) ([]byte, error) {
	if st.readSideClosed {
		if st.rstReceived || st.stopSendingSent {
			return nil, &StreamError{ID: st.ID(), Code: st.streamError.ietfApplicationCode, Remote: st.rstReceived}
		}
		if st.finReceived && st.sequencer.isClosed() {
			return nil, io.EOF
		}
		if st.session.err != nil {
			return nil, st.session.err
		}
		return nil, net.ErrClosed
	}
	if st.session.err != nil {
		return nil, st.session.err
	}
	if data := st.sequencer.peekRegion(offset); len(data) != 0 {
		return data, nil
	}
	if st.sequencer.isClosed() {
		if !st.isStatic && st.ClientStream() == nil {
			st.onFinRead()
		}
		return nil, io.EOF
	}
	return nil, nil
}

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
		ready := func() {
			select {
			case r.ready <- struct{}{}:
			default:
			}
		}
		st.SetClientStream(&testClientStream{Stream: st, data: ready, closeRead: ready})
	})
	return r
}

func (r *testStreamReader) Read(dst []byte) (int, error) {
	for {
		var n int
		var err error
		r.stream.session.onTestSequence(func() {
			var data []byte
			data, err = r.stream.peekTestRegion(r.offset)
			if err == nil && len(data) != 0 {
				n = copy(dst, data)
				r.offset += uint64(n)
				r.stream.sequencer.MarkConsumed(uint64(n))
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
		st.onFinRead()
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

func (st *Stream) testWrite(data []byte, fin bool) error {
	return testResult(st.session, func() error {
		if st.session.err != nil {
			return st.session.err
		}
		if st.writeSideClosed || st.finBuffered {
			return net.ErrClosed
		}
		st.WriteOrBufferData(data, fin)
		return st.session.err
	})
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
