// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/quic_spdy_stream.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"os"
	"time"
)

// QuicSpdyStream enables level triggering for HTTP/3 after the base stream
// is initialized. Static send streams use QuicStream directly.
func newSpdyStream(id uint32, session *Session) *Stream {
	st := newStream(id, session, false)
	st.sequencer.levelTriggered = true
	return st
}

// WriteOrBufferBody is QuicSpdyStream::WriteOrBufferBody. Both writes share
// a packet flusher. Keep them separate through ConsumeData, which checks
// header room even if it later coalesces the STREAM frames.
func (st *Stream) WriteOrBufferBody(header, body []byte, fin bool) (int, error) {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if expired(st.writeDeadline, time.Now()) {
		return 0, os.ErrDeadlineExceeded
	}
	s.flusher.depth++
	defer s.endPacketFlusher()
	if len(header) != 0 {
		if _, err := st.writeDataFrameHeader(header, true); err != nil {
			return 0, err
		}
	}
	// The caller may resume a large Go write after a deadline. Keep the
	// advertised DATA length and queue only its first span under this lock.
	if !fin && len(body) > maxWriteSpan && !st.proxyWriteStopped() {
		body = body[:maxWriteSpan]
	}
	if err := st.writeOrBufferDataAtLevel(body, fin); err != nil {
		return 0, err
	}
	if st.proxyHandle && len(body) != 0 {
		st.writeCallback = writeCallbackPending
		// WriteStreamData checks HasBufferedData after WriteOrBufferBody.
		// Once the peer has stopped reads, nothing new enters the buffer.
		if !st.hasBufferedData() {
			st.writeCallback = writeCallbackOK
		}
	}
	return len(body), nil
}

// WriteHeadersFrame is the transport portion of QuicSpdyStream::WriteHeadersImpl.
// The HTTP/3 encoder has serialized both the frame header and QPACK block.
func (st *Stream) WriteHeadersFrame(header, encodedHeaders []byte, fin bool) error {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	offset := st.sendBuffer.streamOffset
	st.unackedFrameHeadersOffsets.add(offset, offset+uint64(len(header)))
	frame := make([]byte, 0, len(header)+len(encodedHeaders))
	frame = append(frame, header...)
	frame = append(frame, encodedHeaders...)
	return st.writeOrBufferDataAtLevel(frame, fin)
}

// HTTP/3 serializes the DATA header before handing it to the transport.
// WriteMemSlices takes ownership. A DATA header is at most nine bytes,
// so the buffer always copies it inline.
func (st *Stream) writeDataFrameHeader(header []byte, forceWrite bool) (bool, error) {
	canWrite := st.canWriteNewDataAfterData(uint64(len(header)))
	if !canWrite && !forceWrite {
		return false, nil
	}
	offset := st.sendBuffer.streamOffset
	st.unackedFrameHeadersOffsets.add(offset, offset+uint64(len(header)))
	if canWrite {
		// A normal HTTP/3 DATA header always fits in an inlined slice.
		if !willInline(header) {
			header = bytes.Clone(header)
		}
		_, _, err := st.writeMemSlices([][]byte{header}, false, false)
		return err == nil, err
	}
	err := st.writeOrBufferDataAtLevel(header, false)
	return err == nil, err
}

// The CONNECT client normally has no packet acknowledgement listener.
type streamAckListener interface {
	onPacketAcked(bytes int32, ackDelayTime time.Duration)
	onPacketRetransmitted(bytes int32)
}

func (st *Stream) onNewDataAcked(offset, dataLength, newlyAckedLength uint64, _ time.Time, ackDelayTime time.Duration, _ bool) {
	newlyAckedHeaderLength := st.getNumFrameHeadersInInterval(offset, dataLength)
	st.unackedFrameHeadersOffsets.difference(offset, offset+dataLength)
	if st.ackListener != nil {
		st.ackListener.onPacketAcked(int32(newlyAckedLength-newlyAckedHeaderLength), ackDelayTime)
	}
}

func (st *Stream) onSpdyStreamFrameRetransmitted(offset, dataLength uint64) {
	retransmittedHeaderLength := st.getNumFrameHeadersInInterval(offset, dataLength)
	if st.ackListener != nil {
		st.ackListener.onPacketRetransmitted(int32(dataLength - retransmittedHeaderLength))
	}
}

func (st *Stream) getNumFrameHeadersInInterval(offset, dataLength uint64) uint64 {
	var headerAckedLength uint64
	newlyAcked := intervalSet{{offset, offset + dataLength}}
	newlyAcked.intersection(st.unackedFrameHeadersOffsets)
	for _, part := range newlyAcked {
		headerAckedLength += part.length()
	}
	return headerAckedLength
}
