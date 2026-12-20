// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go I/O and decoder bindings for QuicStream and QuicStreamSequencer.

package core

import (
	"fmt"
	"io"
	"net"
	"time"
)

type streamIO struct {
	readErr, writeErr, handleErr error
	pendingConsumed              uint64
}

func (st *Stream) LocalAddr() net.Addr  { return st.session.LocalAddr() }
func (st *Stream) RemoteAddr() net.Addr { return st.session.RemoteAddr() }

// PeekRegion is QuicStreamSequencer::PeekRegion for an HTTP/3 decoder.
// Like QUICHE, the decoder can advance its own cursor past pending body
// fragments. Returned views are immutable and remain valid until the
// matching MarkConsumed. The packet loop calls OnDataAvailable again
// when a gap is filled or the readable region grows.
// A final offset is not EOF until the application has drained the body.
func (st *Stream) PeekRegion(offset uint64) ([]byte, error) {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	return st.peekRegion(offset)
}

// GetReadableRegion borrows one span for the synchronous control and
// QPACK decoders. They return its processed prefix through MarkConsumed.
func (st *Stream) GetReadableRegion() []byte {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil || st.readSideClosed || st.sequencer.ignoreReadData {
		return nil
	}
	iov := st.sequencer.getReadableRegion()
	st.pendingConsumed = maxBytes(st.pendingConsumed, uint64(len(iov)))
	return iov
}

func (st *Stream) peekRegion(offset uint64) ([]byte, error) {
	s := st.session
	// A detached handle can no longer read, but the HTTP/3 decoder
	// still consumes STREAM frames until the transport stream closes.
	if st.onDataAvailable == nil && st.handleErr != nil {
		return nil, st.handleErr
	}
	if err := st.transportReadError(); err != nil {
		return nil, err
	}
	if s.err != nil {
		return nil, s.err
	}
	seq := &st.sequencer
	if offset < seq.numBytesConsumed() || offset > seq.numBytesConsumed()+st.pendingConsumed {
		return nil, fmt.Errorf("quic: decoder offset %d outside [%d, %d]", offset, seq.numBytesConsumed(), seq.numBytesConsumed()+st.pendingConsumed)
	}
	if data := seq.peekRegion(offset); len(data) != 0 {
		// A QPACK block can pause the decoder part way through this region.
		// Peeking again must not count the same bytes twice.
		st.pendingConsumed = maxBytes(st.pendingConsumed, offset-seq.numBytesConsumed()+uint64(len(data)))
		return data, nil
	}
	if st.sequencer.isClosed() {
		st.onFinAvailable()
		return nil, io.EOF
	}
	return nil, nil
}

func (st *Stream) MarkConsumed(n uint64) {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.readSideClosed || n == 0 {
		return
	}
	if n > st.pendingConsumed || !st.sequencer.markConsumed(n) {
		// QuicStreamSequencer::MarkConsumed resets only this stream.
		st.resetWithError(resetErrorFromInternal(rErrorProcessingStream))
		return
	}
	st.pendingConsumed -= n
	st.addBytesConsumed(n, time.Now())
	if st.pendingConsumed == 0 && st.sequencer.isClosed() {
		st.onFinAvailable()
	}
	if s.controlFrameManager.willingToWrite() {
		s.signal()
	}
}

func (st *Stream) transportReadError() error {
	if st.readErr != nil {
		return st.readErr
	}
	if st.readSideClosed {
		if st.finReceived {
			return io.EOF
		}
		return net.ErrClosed
	}
	return nil
}

// StreamReadState keeps the arrival of FIN and consumption of its final
// offset distinct. The decoder observes both under one transport lock.
type StreamReadState struct {
	SequencerClosed bool
	FinReceived     bool
	Reset           bool // RESET_STREAM or a local read cancellation
}

func (st *Stream) ReadState() StreamReadState {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	_, reset := st.readErr.(*StreamError)
	return StreamReadState{
		Reset:           reset,
		SequencerClosed: st.sequencer.isClosed(),
		FinReceived:     st.finReceived,
	}
}

// WriteSideClosed observes the stream itself after a GOAWAY has
// detached its handle. Handle errors alone do not close this direction.
func (st *Stream) WriteSideClosed() bool {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	return st.writeSideClosed
}

func (st *Stream) BufferedDataBytes() uint64 {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	// OnClose detaches the caller even while the session still owns the
	// stream for a final ACK or the next closed-stream cleanup.
	if st.readSideClosed && st.writeSideClosed {
		return 0
	}
	return st.bufferedDataBytes()
}

func (st *Stream) writeError() error {
	if st.handleErr != nil {
		return st.handleErr
	}
	return st.writeErr
}

func (st *Stream) CloseWrite() error {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.proxyWriteStopped() {
		return nil
	}
	if err := st.writeError(); err != nil {
		return err
	}
	if st.writeSideClosed || st.finBuffered {
		return nil
	}
	if s.err != nil {
		return s.err
	}
	return st.writeOrBufferDataAtLevel(nil, true)
}

// Reset is QuicStream::ResetWithError. The STOP_SENDING and
// RESET_STREAM calls share the connection's packet flusher. Neither
// half tests for a previous FIN. Only a reset already sent on that
// half, or a unidirectional stream, suppresses the corresponding frame.
func (st *Stream) Reset(code uint64) {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	// Handle::OnClose clears stream_ even when the session retains
	// a zombie stream for acknowledgements.
	if st.handleErr != nil || st.proxyHandle && st.isZombie() {
		return
	}
	st.resetWithError(resetErrorFromIETF(code))
}

// ResetWithError is called by the HTTP/3 decoder, which can outlive
// the request handle. Only a live transport stream can send a reset.
func (st *Stream) ResetWithError(code uint64) {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streamMap[st.id] != st || st.isZombie() {
		return
	}
	st.resetWithError(resetErrorFromIETF(code))
}

// The protocol loop visits application streams in packet order. Release
// the transport lock while the HTTP/3 decoder reads and consumes regions.
func (st *Stream) notifyDataAvailable() error {
	s := st.session
	callback := st.onDataAvailable
	s.mu.Unlock()
	err := callback()
	s.mu.Lock()
	if s.err != nil {
		return s.err
	}
	return err
}
