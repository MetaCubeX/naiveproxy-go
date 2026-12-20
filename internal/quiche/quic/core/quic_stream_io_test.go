// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Raw transport adapters for the QUIC echo and flow-control tests. HTTP/3
// reads from the sequencer and implements deadlines on the proxy socket.

package core

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"
)

var _ net.Conn = (*Stream)(nil)

func (st *Stream) SetDeadline(t time.Time) error     { return st.setDeadline(t, true, true) }
func (st *Stream) SetReadDeadline(t time.Time) error { return st.setDeadline(t, true, false) }

func (st *Stream) readError() error {
	if st.handleErr != nil {
		return st.handleErr
	}
	return st.transportReadError()
}

func (st *Stream) waitForRead() {
	s := st.session
	ch, deadline := waitChannel(&st.readReady), st.readDeadline
	s.mu.Unlock()
	waitForStream(ch, s.done, deadline)
	s.mu.Lock()
}

func (st *Stream) Read(dst []byte) (int, error) {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if err := st.readError(); err != nil {
			return 0, err
		}
		if len(dst) == 0 {
			return 0, nil
		}
		seq := &st.sequencer

		if st.pendingConsumed != 0 {
			return 0, fmt.Errorf("quic: Read before MarkConsumed")
		} else if n, err := seq.readv(dst); err != nil {
			s.fail(err, false)
			return n, err
		} else if n != 0 {
			st.addBytesConsumed(uint64(n), time.Now())
			if st.sequencer.isClosed() {
				st.onFinAvailable()
			}
			if s.controlFrameManager.willingToWrite() {
				s.signal()
			}
			return n, nil
		}
		if seq.isClosed() {
			st.onFinAvailable()
			return 0, io.EOF
		}

		if s.err != nil {
			return 0, s.err
		}
		st.waitForRead()
	}
}

func (st *Stream) Close() error {
	err := st.CloseWrite()
	st.CancelRead(rstStreamErrorCodeToIETFResetStreamErrorCode(rStreamCancelled))
	return err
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

// Observe the same write notification used by WaitForWriteDrain.
func (st *Stream) testWriteNotification() <-chan struct{} {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	return waitChannel(&st.writeReady)
}

func (st *Stream) waitForTestWriteClose(ctx context.Context) error {
	s := st.session
	for {
		s.mu.Lock()
		if st.writeSideClosed || st.handleErr != nil || s.err != nil {
			s.mu.Unlock()
			return nil
		}
		ready := waitChannel(&st.writeReady)
		s.mu.Unlock()
		select {
		case <-ready:
		case <-s.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
