package core

import (
	"errors"
	"testing"
	"time"
)

func TestHTTP3LocalStaticStreamSequencers(t *testing.T) {
	s := activeTestSession(t)
	s.ietfStreamIDManager.unidirectional.outgoingMaxStreams = 3
	for i, typ := range []uint64{0, 2, 3} {
		st := s.OpenStaticStream(typ)
		if st == nil || st.id != 2+uint32(i)*4 || !st.isStatic || st.staticType != typ ||
			!st.readSideClosed || st.writeSideClosed || st.sequencer.levelTriggered {
			t.Fatalf("unexpected send-only stream for type %d", typ)
		}
		err := st.onStreamFrame(quicFrame{typ: fStream, id: st.id, dataLength: 1, data: []byte{'x'}})
		var ce *ConnectionError
		if !errors.As(err, &ce) || ce.internal != qDataReceivedOnWriteUnidirectionalStream ||
			st.sequencer.numBytesBuffered() != 0 {
			t.Fatalf("delivery to send-only stream %d returned %v", st.id, err)
		}
	}
}

func TestHTTP3StreamSequencerNotifications(t *testing.T) {
	// Leave each byte unread. Only level-triggered streams wake up when
	// subsequent frames extend an already readable region.
	for _, tc := range []struct {
		name   string
		id     uint32
		prefix []byte
		level  bool
	}{
		{"request", 0, nil, true},
		{"incoming reliable", 3, nil, true},
		{"receive control", 3, []byte{0}, true},
		{"receive QPACK encoder", 3, []byte{2}, false},
		{"receive QPACK decoder", 3, []byte{3}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := activeTestSession(t)
			v := &pendingStreamVisitor{}
			if len(tc.prefix) > 0 {
				s.application = v
			} else {
				if tc.id == 0 {
					s.ietfStreamIDManager.bidirectional.outgoingMaxStreams = 1
					v.stream = s.createOutgoingReliableStreamImpl()
				} else {
					v.stream = s.createIncomingReliableStreamImpl(tc.id)
				}
				v.stream.onDataAvailable = func() error { v.calls++; return nil }
			}
			prefix := uint64(len(tc.prefix))
			send := func(pn, off uint64, data []byte, calls int) {
				t.Helper()
				f := quicFrame{typ: fStream, id: tc.id, offset: off, data: data, dataLength: uint16(len(data))}
				if err := s.receiveTestFrames(t, pn, f); err != nil || v.calls != calls {
					t.Fatalf("packet %d got %d calls, want %d, err %v", pn, v.calls, calls, err)
				}
			}
			send(1, 0, append(tc.prefix, 'a'), 1)
			st := v.stream
			if st == nil || st.id != tc.id || st.sequencer.levelTriggered != tc.level ||
				st.isStatic != (prefix > 0) || st.readSideClosed || st.writeSideClosed != (tc.id == 3) {
				t.Fatal("unexpected receive stream state")
			}
			send(2, prefix, []byte{'a'}, 1)
			send(3, prefix+2, []byte{'c'}, 1)
			calls := 1
			if tc.level {
				calls++
			}
			send(4, prefix+1, []byte{'b'}, calls)
			if got := string(st.GetReadableRegion()); got != "abc" {
				t.Fatalf("region %q", got)
			}
			st.MarkConsumed(3)
			send(5, prefix+3, []byte{'d'}, calls+1)
		})
	}
}

type recordingStreamAckListener struct {
	acked, retransmitted []uint64
	delay                time.Duration
}

func (r *recordingStreamAckListener) onPacketAcked(n int32, delay time.Duration) {
	r.acked = append(r.acked, uint64(n))
	r.delay = delay
}

func (r *recordingStreamAckListener) onPacketRetransmitted(n int32) {
	r.retransmitted = append(r.retransmitted, uint64(n))
}

func TestSpdyAckExcludesFrameHeaders(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	r := &recordingStreamAckListener{}
	st.ackListener = r
	if err := st.WriteHeadersFrame([]byte{1, 3}, []byte("abc"), false); err != nil {
		t.Fatal(err)
	}
	if n, err := st.WriteOrBufferBody([]byte{0, 4}, []byte("body"), true); n != 4 || err != nil {
		t.Fatal(n, err)
	}
	hdr := st.unackedFrameHeadersOffsets
	if len(hdr) != 2 || hdr[0] != (interval{0, 2}) || hdr[1] != (interval{5, 7}) {
		t.Fatal("HTTP/3 frame header offsets", hdr)
	}
	for i := 0; i < 2; i++ {
		f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.start)
		s.onCanWrite(&f)
		if b, err := f.flush(); err != nil || len(b) == 0 {
			t.Fatal("flush", i, err)
		}
	}
	if !st.finSent || st.sendBuffer.streamBytesWritten != 11 {
		t.Fatal("buffered data not sent")
	}
	ack := func(offset, length uint64, fin bool) bool {
		return s.onFrameAcked(application, frameRecord{typ: fStream, id: st.id, offset: offset, length: length, fin: fin}, 5*time.Millisecond, s.start, false)
	}
	if !ack(1, 5, false) || ack(1, 5, false) || len(r.acked) != 1 || r.acked[0] != 3 || r.delay != 5*time.Millisecond {
		t.Fatal("partial and duplicate ACK", r, s.err)
	}
	st.onStreamFrameRetransmitted(6, 5, true)
	if len(r.retransmitted) != 1 || r.retransmitted[0] != 4 {
		t.Fatal("remaining frame header was counted", r)
	}
	if !ack(0, 11, true) || len(r.acked) != 2 || r.acked[1] != 4 || len(st.unackedFrameHeadersOffsets) != 0 || st.isWaitingForAcks() || s.sent.stats.applicationDataAcked != 11 {
		t.Fatal("overlapping final ACK", r, s.err)
	}
}

func TestSpdyWriteHeaderThreshold(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	if err := st.WriteOrBufferData(make([]byte, bufferedDataThreshold-2), false); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.writeDataFrameHeader([]byte{0, 1}, false); ok || err != nil || len(st.unackedFrameHeadersOffsets) != 0 {
		t.Fatal("threshold equality must not consume an unforced header", ok, err)
	}
	if ok, err := st.writeDataFrameHeader([]byte{0, 1}, true); !ok || err != nil || len(st.unackedFrameHeadersOffsets) != 1 {
		t.Fatal("forced header", ok, err)
	}
	n := len(s.flusher.direct)
	if bytes, fin, err := st.writeMemSlices([][]byte{{'x'}}, true, false); bytes != 0 || fin || err != nil || len(s.flusher.direct) != n {
		t.Fatal("rejected slice queued a write", bytes, fin, err)
	}
	if bytes, fin, err := st.writeMemSlices(nil, true, false); bytes != 0 || !fin || err != nil || !st.finBuffered {
		t.Fatal("empty FIN", bytes, fin, err)
	}
}

func TestDetachedProxyDecoder(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	called := false
	st.AttachProxyHandle(func() error {
		called = true
		data, err := st.PeekRegion(0)
		if err != nil || string(data) != "late" || st.ReadState().SequencerClosed {
			t.Fatal("pending stream data", string(data), err)
		}
		st.MarkConsumed(uint64(len(data)))
		if !st.ReadState().SequencerClosed {
			t.Fatal("final offset not observed synchronously")
		}
		return nil
	}, nil)
	retry := errors.New("GOAWAY")
	st.DetachHandle(retry)
	if err := st.WriteOrBufferData([]byte("x"), false); err != retry {
		t.Fatal(err)
	}
	st.Reset(0x10c)
	if st.WriteSideClosed() || len(s.controlFrameManager.testFrames()) != 0 {
		t.Fatal("detached handle reset a live decoder")
	}
	s.mu.Lock()
	err := st.onStreamFrame(quicFrame{typ: fStream, id: st.id, data: []byte("late"), dataLength: 4, fin: true})
	s.mu.Unlock()
	if err != nil || !called {
		t.Fatal("late STREAM did not reach decoder", err)
	}
	st.ResetWithError(0x10d)
	frames := s.controlFrameManager.testFrames()
	if !st.WriteSideClosed() || len(frames) != 2 || frames[0].typ != fStopSending || frames[1].typ != fRSTStream || frames[0].value != 0x10d || frames[1].value != 0x10d {
		t.Fatal("decoder reset lost after detachment", frames)
	}
}

func TestSpdyResetBundlesControlBeforeClose(t *testing.T) {
	for _, state := range []string{"ready", "completed", "inflight"} {
		blocked := state != "ready"
		s := activeTestSession(t)
		writer := &chromiumPacketWriter{completed: make(chan datagramWrite, 1), pending: make(chan []byte, 1)}
		s.writer = writer
		if blocked {
			writer.packet = writer.buffer[:7]
			copy(writer.packet, "pending")
		}
		st := s.createStream(4)
		qpack := newStream(6, s, true)
		qpack.staticType = 3
		s.activateStream(qpack)
		if state == "inflight" {
			if _, err := st.WriteOrBufferBody([]byte{0, 1}, []byte{'x'}, false); err != nil {
				t.Fatal(err)
			}
		}
		bundled := 0
		s.application = &bundleApplication{write: func() {
			bundled++
			if state == "completed" {
				writer.completed <- datagramWrite{n: len(writer.packet)}
			}
			flush := qpack.ScopedPacketFlusher()
			defer flush()
			if err := qpack.WriteOrBufferData([]byte{3}, false); err != nil {
				t.Fatal(err)
			}
			if err := qpack.WriteOrBufferData([]byte{0x44}, false); err != nil {
				t.Fatal(err)
			}
		}}
		st.AttachProxyHandle(func() error {
			st.ResetWithError(0x107)
			st.ResetWithError(0x10e)
			return newConnectionCloseFrame(qInvalidHeadersStreamData, 0, "Trailers are malformed", 0)
		}, nil)
		packet := peerPacket(t, s, 1, quicFrame{typ: fStream, id: 4, dataLength: 8, data: []byte("trailers")})
		s.mu.Lock()
		ok := s.onChromiumPacket(packet, s.start)
		s.mu.Unlock()
		e, closeErr := s.err.(*ConnectionError)
		if ok || !closeErr || e.internal != qInvalidHeadersStreamData || bundled != 1 || writer.isWriteBlocked() != (state == "inflight") || len(writer.pending) != 0 {
			t.Fatal("packet callback", blocked, bundled, s.err)
		}
		dst := writer.buffer[:]
		if state == "inflight" {
			dst = make([]byte, maxOutgoingPacketSize)
		}
		wire := s.sendConnectionClosePacket(e, dst, s.start)
		if state == "inflight" && string(writer.packet) != "pending" {
			t.Fatal("overwrote outstanding datagram")
		}
		if len(wire) != 1 {
			t.Fatal("expected a single closing datagram", len(wire))
		}
		_, all := readApplicationFrames(t, s, wire[0])
		var frames []quicFrame
		for _, frame := range all {
			if frame.typ != fAck {
				frames = append(frames, frame)
			}
		}
		if len(frames) != 4 || frames[0].typ != fStream || frames[0].id != 6 || string(frames[0].data) != "\x03\x44" || frames[1].typ != fStopSending || frames[1].value != 0x107 || frames[2].typ != fRSTStream || frames[2].value != 0x107 || frames[3].typ != fConnectionClose || frames[3].close.internal != qInvalidHeadersStreamData {
			t.Fatal("missing or reordered reset frames", blocked, frames)
		}
	}
}

func TestSpdyResetWhileWriterBlocked(t *testing.T) {
	s := activeTestSession(t)
	writer := &chromiumPacketWriter{completed: make(chan datagramWrite, 1), pending: make(chan []byte, 1)}
	s.writer = writer
	writer.packet = writer.buffer[:7]
	copy(writer.packet, "pending")
	st := s.createStream(4)
	qpack := newStream(6, s, true)
	qpack.staticType = 3
	s.activateStream(qpack)
	write := func(b []byte) {
		if err := qpack.WriteOrBufferData(b, false); err != nil {
			t.Fatal(err)
		}
	}
	s.application = &bundleApplication{write: func() {
		flush := qpack.ScopedPacketFlusher()
		defer flush()
		write([]byte{3})
		write([]byte{0x44})
	}}
	st.AttachProxyHandle(func() error {
		st.ResetWithError(0x107)
		write([]byte{0x44})
		return nil
	}, nil)
	packet := peerPacket(t, s, 1, quicFrame{typ: fStream, id: 4, dataLength: 7, data: []byte("headers")})
	s.mu.Lock()
	ok := s.onChromiumPacket(packet, s.start)
	s.mu.Unlock()
	if !ok || string(writer.packet) != "pending" || s.flusher.beforeControl != 2 || len(writer.pending) != 0 {
		t.Fatal("overwrote busy writer or dropped nested write", s.err, s.flusher.beforeControl)
	}
	if err := writer.onWriteComplete(datagramWrite{n: 7}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		s.mu.Lock()
		wire, err := s.quicConnection.onCanWrite(writer.buffer[:], s.start)
		s.mu.Unlock()
		if err != nil || len(wire) == 0 {
			t.Fatal(i, err)
		}
		_, all := readApplicationFrames(t, s, wire)
		var frames []quicFrame
		for _, frame := range all {
			if frame.typ != fAck {
				frames = append(frames, frame)
			}
		}
		if i == 0 {
			if len(frames) != 3 || frames[0].typ != fStream || string(frames[0].data) != "\x03\x44" || frames[1].typ != fStopSending || frames[2].typ != fRSTStream {
				t.Fatal("unexpected first cancellation", frames)
			}
		} else if len(frames) != 1 || frames[0].typ != fStream || frames[0].offset != 2 || string(frames[0].data) != "\x44" {
			t.Fatal("unexpected second cancellation", frames)
		}
	}
}

// Only a write drained before the terminal event may complete successfully.
func TestProxyWriteCompletionOrder(t *testing.T) {
	for _, closeBy := range []string{"stop", "goaway", "connection"} {
		for _, order := range []string{"write-first", "close-first", "partial", "continuation"} {
			t.Run(closeBy+"/"+order, func(t *testing.T) {
				s := activeTestSession(t)
				st := s.createStream(0)
				var calls int
				st.AttachProxyHandle(nil, func() {
					calls++
					if st.BufferedDataBytes() != 0 {
						t.Error("callback before drain")
					}
				})
				body := []byte("stop now")
				header := []byte{0, 8}
				switch order {
				case "partial":
					header, body = []byte{0, 0x50, 0}, make([]byte, 4096)
				case "continuation":
					header[1] += 4
				}
				if n, err := st.WriteOrBufferBody(header, body, false); err != nil || n != len(body) {
					t.Fatal(n, err)
				}
				flush := func() {
					t.Helper()
					s.mu.Lock()
					wire, err := s.quicConnection.onCanWrite(make([]byte, maxOutgoingPacketSize), s.start)
					s.mu.Unlock()
					if err != nil || len(wire) == 0 {
						t.Fatal("missing write", err)
					}
				}
				if order != "close-first" {
					flush()
					if st.hasBufferedData() != (order == "partial") {
						t.Fatal("unexpected buffered data", st.bufferedDataBytes())
					}
				}
				if order == "continuation" {
					if err := st.WriteOrBufferData([]byte("more"), false); err != nil {
						t.Fatal(err)
					}
				}
				switch closeBy {
				case "stop":
					st.CancelRead(0x10c)
					if err := st.onStopSending(resetErrorFromIETF(0x10c)); err != nil {
						t.Fatal(err)
					}
					s.cleanUpClosedStreams()
				case "goaway":
					st.DetachHandle(errors.New("retry request"))
					// GOAWAY leaves the stream on the transport. A later drain
					// must not run the callback of an already detached handle.
					if order == "close-first" {
						flush()
					}
				case "connection":
					s.fail(newConnectionCloseFrame(qInternalError, 0, "closed", 0), false)
					s.onConnectionClosed()
				}
				want := 0
				if order == "write-first" || order == "continuation" {
					want = 1
				}
				if calls != want || st.WriteErr() == nil {
					t.Fatalf("got %d callbacks, want %d, terminal error %v", calls, want, st.WriteErr())
				}
			})
		}
	}
}

// Resetting the stream from Handle::OnCanWrite flushes the packet that
// contains its STREAM frame. The next stream needs a fresh packet.
func TestResetFromOnCanWriteWithAnotherStream(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		s := activeTestSession(t)
		first, next := s.createStream(0), s.createStream(4)
		var completed []uint64
		first.AttachProxyHandle(nil, func() {
			completed = append(completed, first.ID())
			first.ResetWithError(0x10c)
		})
		next.AttachProxyHandle(nil, func() { completed = append(completed, next.ID()) })
		for _, st := range []*Stream{first, next} {
			if err := st.WriteOrBufferData([]byte("body"), false); err != nil {
				t.Fatal(err)
			}
		}
		if blocked {
			s.pauseStreamWrites()
		}
		var delivered []uint32
		for i := 0; i < 4 && len(completed) < 2; i++ {
			// The blocked list schedules the next write on the send alarm.
			if err := s.fireAlarms(s.start, nil, nil); err != nil {
				t.Fatal(err)
			}
			s.mu.Lock()
			wire, err := s.quicConnection.onCanWrite(make([]byte, maxOutgoingPacketSize), s.start)
			s.mu.Unlock()
			if err != nil || len(wire) == 0 {
				t.Fatalf("blocked=%t: datagram %d: %d bytes, %v", blocked, i, len(wire), err)
			}
			_, frames := readApplicationFrames(t, s, wire)
			for _, frame := range frames {
				if frame.typ == fStream {
					if string(frame.data) != "body" {
						t.Fatalf("stream %d: %q", frame.id, frame.data)
					}
					delivered = append(delivered, frame.id)
				}
			}
		}
		if len(completed) != 2 || completed[0] != 0 || completed[1] != 4 || !first.rstSent ||
			len(delivered) != 2 || delivered[0] != 0 || delivered[1] != 4 {
			t.Fatalf("blocked=%t: callbacks %v, sent %v, reset %t", blocked, completed, delivered, first.rstSent)
		}
	}
}

func TestProxyWriteFromOnCanWrite(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		s := activeTestSession(t)
		st := s.createStream(0)
		calls := 0
		st.AttachProxyHandle(nil, func() {
			calls++
			if calls == 1 {
				if _, err := st.WriteOrBufferBody([]byte{0, 1}, []byte{'b'}, false); err != nil {
					t.Error(err)
				}
			} else if calls == 2 {
				st.ResetWithError(0x10c)
			}
		})
		if _, err := st.WriteOrBufferBody([]byte{0, 1}, []byte{'a'}, false); err != nil {
			t.Fatal(err)
		}
		if blocked {
			s.pauseStreamWrites()
		}
		for i := 0; i < 3 && calls < 2; i++ {
			s.mu.Lock()
			_, err := s.quicConnection.onCanWrite(make([]byte, maxOutgoingPacketSize), s.start)
			s.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
		}
		if calls != 2 || !st.rstSent || st.sendBuffer.streamBytesWritten != 6 {
			t.Fatalf("blocked=%v: %d callbacks, %d bytes, reset %t", blocked, calls, st.sendBuffer.streamBytesWritten, st.rstSent)
		}
	}
}
