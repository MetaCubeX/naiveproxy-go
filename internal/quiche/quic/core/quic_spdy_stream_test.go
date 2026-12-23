package core

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

func TestH3RequestStreamFrameErrors(t *testing.T) {
	for _, tt := range []struct {
		wire   string
		code   QuicErrorCode
		detail string
	}{
		{"", qHTTPInvalidFrameSequenceOnSPDYStream, "Received FIN before finishing receiving HTTP headers."},
		{"010300", qHTTPInvalidFrameSequenceOnSPDYStream, "Received FIN before finishing receiving HTTP headers."},
		{"000161", qHTTPInvalidFrameSequenceOnSPDYStream, "Unexpected DATA frame received."},
		{"01030000d9010200000000", qHTTPInvalidFrameSequenceOnSPDYStream, "Unexpected DATA frame received."},
		{"01030000d9010200000100", qHTTPInvalidFrameSequenceOnSPDYStream, "HEADERS frame received after trailing HEADERS."},
		{"01030000d901030000d9", qInvalidHeadersStreamData, "Trailers are malformed"},
		{"0100", qQPACKDecompressionFailed, "Error decoding headers on stream 12: Incomplete header data prefix."},
		{"0103000080", qQPACKDecompressionFailed, "Error decoding headers on stream 12: Invalid relative index."},
		{"01030000d9010100", qQPACKDecompressionFailed, "Error decoding trailers on stream 12: Incomplete header data prefix."},
		{"0d0100", qHTTPFrameUnexpectedOnSPDYStream, "Max Push Id frame received on data stream"},
		{"070100", qHTTPFrameUnexpectedOnSPDYStream, "Goaway frame received on data stream"},
		{"0400", qHTTPFrameUnexpectedOnSPDYStream, "Settings frame received on data stream"},
		{"800f0700020069", qHTTPFrameUnexpectedOnSPDYStream, "Priority update frame received on data stream"},
		{"0c00", qHTTPFrameUnexpectedOnSPDYStream, "ORIGIN frame received on data stream"},
		{"408900", qHTTPFrameUnexpectedOnSPDYStream, "ACCEPT_CH frame received on data stream"},
	} {
		t.Run(tt.wire, func(t *testing.T) {
			for _, singleByte := range []bool{false, true} {
				s := newTestSpdySession(1 << 18)
				var o headerObserver
				o.newStream(t, s, 12)
				in := httpHex(tt.wire)
				if singleByte {
					for i := range in {
						o.deliver(in[i : i+1])
					}
				} else {
					o.deliver(in)
				}
				o.onFin()
				requireSessionError(t, s, tt.code, tt.detail)
			}
		})
	}
}

func TestH3RequestStreamReset(t *testing.T) {
	for _, tt := range []struct {
		name, value string
		maxBytes    uint64
		code        RstStreamErrorCode
	}{
		{":status", "200", 42, 0},
		{":status", "200", 41, HeadersTooLarge},
		{"x", "1\n2", 512, BadApplicationPayload},
		{"x", "1\r2", 512, BadApplicationPayload},
		{"x", "1\x002", 512, BadApplicationPayload},
		{"", "empty", 512, BadApplicationPayload},
		{"x y", "spaces", 512, BadApplicationPayload},
		{"connection", "close", 512, BadApplicationPayload},
		{"keep-alive", "yes", 512, BadApplicationPayload},
		{"proxy-connection", "yes", 512, BadApplicationPayload},
		{"transfer-encoding", "chunked", 512, BadApplicationPayload},
	} {
		s := newTestSpdySession(tt.maxBytes)
		var o headerObserver
		o.newStream(t, s, 0)
		// A literal with an explicit name preserves a NUL in the field value.
		h := []byte{0, 0}
		if n := len(tt.name); n < 7 {
			h = append(h, 0x20+byte(n))
		} else {
			h = append(h, 0x27, byte(n-7))
		}
		h = append(h, tt.name...)
		h = append(h, byte(len(tt.value)))
		h = append(h, tt.value...)
		wire := append(SerializeHeadersFrameHeader(uint64(len(h))), h...)
		o.deliver(wire)
		if s.Err() != nil || o.streamError.internal != tt.code || (o.block == nil) != (tt.code != 0) {
			t.Fatalf("%q %q maximum %d reset %#x, want %#x, error %v", tt.name, tt.value, tt.maxBytes, o.streamError.internal, tt.code, s.Err())
		}
	}
}

func TestOversizedTrailersAfterHeaders(t *testing.T) {
	for _, fin := range []bool{false, true} {
		s := newTestSpdySession(42)
		var o headerObserver
		o.newStream(t, s, 4)
		o.deliver(httpHex("01030000d9")) // :status 200, exactly 42 bytes
		o.fin = fin
		o.deliver(httpHex("01040000d9c2")) // oversized, illegal :status in trailers
		if o.streamError.internal != HeadersTooLarge || o.TrailersDecompressed() {
			t.Fatalf("FIN %t reset %#x, trailers %+v", fin, o.streamError.internal, &o.ReceivedTrailers)
		}
		// OnStreamHeaderList tests IsDoneReading after the size reset.
		// Only the FIN case with no outstanding body skips trailer parsing.
		if !fin {
			requireSessionError(t, s, qInvalidHeadersStreamData, "Trailers are malformed")
		} else if s.Err() != nil {
			t.Fatal(s.Err())
		}
	}
}

func TestOversizedTrailersResetDuringDecode(t *testing.T) {
	for _, unreadBody := range []bool{false, true} {
		for _, fin := range []bool{false, true} {
			s := newTestSpdySession(42)
			var o headerObserver
			st := o.newStream(t, s, 4)
			o.deliver(httpHex("01030000d9")) // :status 200, exactly 42 bytes
			if unreadBody {
				o.deliver(httpHex("000161"))
			}
			o.available = 0
			o.fin = fin
			// x: 0123456789 costs 43 bytes. Reset stops the decoder
			// before the next call to PeekRegion can return EOF.
			o.deliver(httpHex("010f000021780a30313233343536373839"))
			if s.Err() != nil || o.streamError.internal != HeadersTooLarge {
				t.Fatalf("unread %t FIN %t: reset %#x, error %v", unreadBody, fin, o.streamError.internal, s.Err())
			}
			if st.HasBytesToRead() {
				t.Errorf("unread %t FIN %t: local reset retained a borrowed body", unreadBody, fin)
			}
			// QuicSpdyStream checks the final offset after returning
			// from ProcessInput, including when it stopped on reset.
			wantAvailable := 0
			if fin && !unreadBody {
				wantAvailable = 1
			}
			if o.available != wantAvailable {
				t.Errorf("unread %t FIN %t: body notifications %d, want %d", unreadBody, fin, o.available, wantAvailable)
			}
		}
	}
}

func TestH3RequestStreamBodyCredits(t *testing.T) {
	// Header and frame prefix bytes are consumed immediately up to the first
	// unread body byte. METADATA, unknown frames and trailing HEADERS can only
	// be acknowledged when the preceding body fragments have been consumed.
	headers := httpHex("01030000d9")
	before := httpHex("0003616263")
	between := httpHex("404d01642101650000")
	after := httpHex("00026667")
	trailers := httpHex("0106000021780179")
	wire := bytes.Join([][]byte{headers, before, between, after, trailers}, nil)
	for _, finFirst := range []bool{true, false} {
		for _, fragment := range []int{len(wire), 1, 9} {
			s := newTestSpdySession(1 << 18)
			var o headerObserver
			st := o.newStream(t, s, 0)
			for in := wire; len(in) != 0; {
				n := fragment
				if n > len(in) {
					n = len(in)
				}
				if got := o.deliver(in[:n]); got != n {
					t.Fatalf("consumed %d/%d %v", got, n, s.Err())
				}
				in = in[n:]
			}
			if finFirst {
				o.onFin()
			}
			if s.Err() != nil || o.streamError.internal != 0 || !st.FinishedReadingHeaders() || !o.TrailersDecompressed() || !st.HasBytesToRead() {
				t.Fatalf("response state %+v %v", st, s.Err())
			}
			if it := o.ReceivedTrailers.Find("x"); it == nil || it.Value() != "y" {
				t.Fatalf("trailers %+v", headerblock.Consolidated(&o.ReceivedTrailers))
			}
			read := func(want string, expected int) {
				t.Helper()
				dst := make([]byte, len(want))
				if n := st.Readv(dst); n != len(want) || string(dst) != want || o.sequencer.numBytesConsumed() != uint64(expected) {
					t.Fatalf("body %q of %d, credits %d, want %q and %d", dst, n, o.sequencer.numBytesConsumed(), want, expected)
				}
			}
			read("", len(headers)+2)
			read("ab", len(headers)+4)
			read("c", len(headers)+len(before)+len(between)+2)
			if st.IsDoneReading() || o.IsSequencerClosed() {
				t.Fatal("FIN completed the body before the final DATA was consumed")
			}
			read("fg", len(wire))
			if st.HasBytesToRead() {
				t.Fatal("pending body")
			}
			if st.IsDoneReading() || st.FinishedReadingTrailers() {
				t.Fatal("returning flow control credit consumed trailers")
			}
			st.MarkTrailersConsumed()
			if !finFirst {
				if st.FinishedReadingTrailers() {
					t.Fatal("trailer consumption without FIN")
				}
				o.onFin()
			}
			if !st.IsDoneReading() {
				t.Fatal("expected EOF only after FIN, body and trailer consumption")
			}
		}
	}
}

func TestH3CancelBlockedHeaders(t *testing.T) {
	for _, fin := range []bool{false, true} {
		s := newTestSpdySession(1 << 18)
		var o headerObserver
		var instructions capturedStream
		s.Decoder.SetQpackStreamSenderDelegate(newQpackSendStream(&instructions, QpackDecoderStream))
		st := o.newStream(t, s, 8)
		s.Decoder.EncoderStreamReceiver().Decode(httpHex("3fe11f"))
		prefix := httpHex("01040280d910")
		combined := append(prefix, httpHex("000161")...)
		if n := o.deliver(combined); n != len(prefix) || !st.BlockedOnDecodingHeaders() {
			t.Fatalf("not blocked after %d bytes, error %v", n, s.Err())
		}
		if fin {
			o.onFin()
		}
		st.Reset(StreamCancelled)
		if o.accumulatorAtClose != fin {
			t.Fatalf("FIN %v observer lifetime did not follow ResetWithError", fin)
		}
		// OnClose drops the accumulator. Only successful header decoding
		// unblocks a live stream and resumes HTTP/3 frame processing.
		if st.qpackDecodedHeadersAccumulator != nil || !st.BlockedOnDecodingHeaders() {
			t.Fatal("closing a blocked stream should detach its observer without resuming")
		}
		s.Decoder.FlushDecoderStream()
		var want []byte
		if !fin {
			want = httpHex("0348")
		}
		if !bytes.Equal(instructions.Bytes(), want) {
			t.Fatalf("FIN %v decoder %x, want %x", fin, instructions.Bytes(), want)
		}
		s.Decoder.EncoderStreamReceiver().Decode(httpHex("6eac72486aa6593eab2ad616ba3d7f0131"))
		before := o.sequencerOffset
		o.OnStreamFrame(NewStreamFrame(o.id, fin, 0, combined))
		if err := o.session.err; err != nil {
			t.Fatal(err)
		}
		if o.sequencerOffset != before || o.block != nil || o.unblocked != 0 || s.Err() != nil {
			t.Fatalf("cancelled stream received headers %v", s.Err())
		}
		s.Decoder.Close()
	}
}

func TestSequencerResetCancelsQpack(t *testing.T) {
	transport := activeTestSession(t)
	s := transport.testClient().SpdySession
	s.initializeTestCodecs()
	transport.application = s
	transport.writer = &chromiumPacketWriter{pending: make(chan []byte, 1)}
	var instructions capturedStream
	s.Decoder.SetQpackStreamSenderDelegate(newQpackSendStream(&instructions, QpackDecoderStream))
	stream := NewSpdyStream(0, s)
	stream.SetClientStream(&spdyTestClient{stream})
	raw := stream.Stream
	transport.ActivateStream(raw)

	// Marking unread bytes as consumed is a sequencer error. The reset
	// must go through QuicSpdyStream before QuicStream sends the frames.
	raw.sequencer.MarkConsumed(1)
	if got := instructions.Bytes(); !bytes.Equal(got, []byte{0x03, 0x40}) {
		t.Fatalf("missing stream cancellation: %x", got)
	}
	if raw.streamError.internal != rErrorProcessingStream || raw.streamError.ietfApplicationCode != 0x101 ||
		!raw.stopSendingSent || !raw.rstSent || transport.Err() != nil {
		t.Fatalf("reset %+v, stop %t rst %t session %v", raw.streamError, raw.stopSendingSent, raw.rstSent, transport.Err())
	}
}

func TestH3PeerResetThenLocalReset(t *testing.T) {
	for _, fin := range []bool{false, true} {
		s := newTestSpdySession(1 << 18)
		var o headerObserver
		var instructions capturedStream
		s.Decoder.SetQpackStreamSenderDelegate(newQpackSendStream(&instructions, QpackDecoderStream))
		st := o.newStream(t, s, 8)
		s.Decoder.EncoderStreamReceiver().Decode(httpHex("3fe11f"))
		o.deliver(httpHex("01040280d910"))
		if !st.BlockedOnDecodingHeaders() {
			t.Fatal("expected a blocked header section")
		}
		if fin {
			o.onFin()
		}
		st.onStreamReset(rstStreamFrame{streamID: st.id, byteOffset: o.nextOffset, ietfErrorCode: 0x10c, errorCode: rStreamCancelled})
		if err := st.session.err; err != nil {
			t.Fatal(err)
		}
		if (st.qpackDecodedHeadersAccumulator != nil) != fin {
			t.Fatalf("FIN %v observer lifetime did not follow OnStreamReset", fin)
		}
		// A local Disconnect can reset the other half independently.
		// Both paths check fin_received before emitting cancellation.
		st.Reset(StreamCancelled)
		s.Decoder.FlushDecoderStream()
		var want []byte
		if !fin {
			want = httpHex("034848")
		}
		if !bytes.Equal(instructions.Bytes(), want) {
			t.Fatalf("FIN %v decoder %x, want %x", fin, instructions.Bytes(), want)
		}
		s.Decoder.Close()
	}
}

func TestH3ResponseStatus(t *testing.T) {
	for _, tt := range []struct {
		text string
		code int
	}{
		{"", 0}, {"100", 100}, {"103", 103}, {"200", 200}, {"599", 599}, {"600", 0}, {"020", 0}, {"500 OK", 0}, {"20a", 0}, {"2a0", 0},
	} {
		b := new(common.HttpHeaderBlock)
		b.Insert(":status", tt.text)
		if code, ok := ParseHeaderStatusCode(b); code != tt.code || ok != (tt.code != 0) {
			t.Fatalf("status %q got %d %v", tt.text, code, ok)
		}
	}
}

func TestH3ResumeBlockedHeadersReadsBufferedData(t *testing.T) {
	s := newTestSpdySession(1 << 18)
	var o headerObserver
	st := o.newStream(t, s, 8)
	s.Decoder.EncoderStreamReceiver().Decode(httpHex("3fe11f"))
	prefix := httpHex("01040280d910")
	combined := append(prefix, httpHex("0003616263")...)
	if n := o.deliver(combined); n != len(prefix) || !st.BlockedOnDecodingHeaders() || o.available != 0 {
		t.Fatalf("before unblock consumed %d notifications %d", n, o.available)
	}
	s.Decoder.EncoderStreamReceiver().Decode(httpHex("6eac72486aa6593eab2ad616ba3d7f0131"))
	if s.Err() != nil || st.BlockedOnDecodingHeaders() || o.unblocked != 1 || o.available != 1 ||
		st.sequencerOffset != uint64(len(combined)) || o.sequencer.numBytesConsumed() != uint64(len(combined)-3) {
		t.Fatalf("unblock state %+v session error %v", o, s.Err())
	}
	var data [3]byte
	if n := st.Readv(data[:]); n != len(data) || string(data[:]) != "abc" || o.sequencer.numBytesConsumed() != uint64(len(combined)) {
		t.Fatalf("body %q, consumed %d", data, o.sequencer.numBytesConsumed())
	}
	o.onFin()
	o.onFin()
	if o.available != 2 {
		t.Fatalf("FIN delivered %d additional notifications", o.available-1)
	}
}

func TestH3MissingHeaderAccumulator(t *testing.T) {
	for _, end := range []bool{false, true} {
		s := newTestSpdySession(1 << 18)
		var o headerObserver
		st := o.newStream(t, s, 4)
		var ok bool
		if end {
			ok = st.OnHeadersFrameEnd()
		} else {
			ok = st.OnHeadersFramePayload([]byte{0})
		}
		if ok {
			t.Fatal("accepted a header without its accumulator")
		}
		requireSessionError(t, s, qInternalError, "Error decoding headers on stream 4: qpack_decoded_headers_accumulator_ is nullptr")
	}
}

func TestHTTP3LocalStaticStreamSequencers(t *testing.T) {
	for i, typ := range []uint64{ControlStream, QpackDecoderStream, QpackEncoderStream} {
		s := activeTestSession(t)
		s.ietfStreamIDManager.unidirectional.outgoingMaxStreams = 3
		spdy := s.testClient().SpdySession
		spdy.initializeTestCodecs()
		spdy.MaybeInitializeHttp3UnidirectionalStreams()
		st := s.streamMap[2+uint32(i)*4]
		if st == nil || st.id != 2+uint32(i)*4 || !st.isStatic || st.ClientStream() != nil || testSendStreamType(st) != typ ||
			!st.readSideClosed || st.writeSideClosed || st.sequencer.levelTriggered {
			t.Fatalf("unexpected send-only stream for type %d", typ)
		}
		st.OnStreamFrame(streamFrame{streamID: st.id, dataLength: 1, dataBuffer: []byte{'x'}})
		err := s.err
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
				v.stream = s.createTestSpdyStream(tc.id).Stream
				v.stream.sequencer.stream = &pendingStreamObserver{v.stream.frameHandler(), v}
			}
			prefix := uint64(len(tc.prefix))
			send := func(pn, off uint64, data []byte, calls int) {
				t.Helper()
				f := streamFrame{streamID: tc.id, offset: off, dataBuffer: data, dataLength: uint16(len(data))}.quicFrame()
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
			if got := string(st.sequencer.GetReadableRegion()); got != "abc" {
				t.Fatalf("region %q", got)
			}
			st.sequencer.MarkConsumed(3)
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

func (s *Session) createTestSpdyStream(id uint32) *SpdyStream {
	session := s.testClient().SpdySession
	session.initializeTestCodecs()
	stream := NewSpdyStream(id, session)
	stream.SetClientStream(&spdyTestClient{stream})
	s.ActivateStream(stream.Stream)
	return stream
}

func TestSpdyAckExcludesFrameHeaders(t *testing.T) {
	s := activeTestSession(t)
	st := s.createTestSpdyStream(0)
	r := &recordingStreamAckListener{}
	st.ackListener = r
	s.writer = &chromiumPacketWriter{pending: make(chan []byte, 1)}
	headers := headerblock.New(common.Headers{{Name: ":status", Value: "200"}})
	if n := st.WriteHeaders(headers, false); s.err != nil || n != 3 {
		t.Fatal(n, s.err)
	}
	if len(s.writer.pending) != 1 {
		t.Fatal("missing HEADERS packet")
	}
	s.writer.onWriteComplete(datagramWrite{n: len(<-s.writer.pending)})
	st.WriteOrBufferBody([]byte("body"), true)
	if s.err != nil {
		t.Fatal(s.err)
	}
	hdr := st.unackedFrameHeadersOffsets
	if len(hdr) != 2 || hdr[0] != (interval{0, 2}) || hdr[1] != (interval{5, 7}) {
		t.Fatal("HTTP/3 frame header offsets", hdr)
	}
	if len(s.writer.pending) != 1 {
		t.Fatal("missing DATA packet")
	}
	if !st.finSent || st.sendBuffer.streamBytesWritten != 11 {
		t.Fatal("buffered data not sent")
	}
	ack := func(offset, length uint64, fin bool) bool {
		return s.onFrameAcked(streamFrame{streamID: st.id, offset: offset, dataLength: uint16(length), fin: fin}.quicFrame(), 5*time.Millisecond, s.stats.start, false)
	}
	if !ack(1, 5, false) || ack(1, 5, false) || len(r.acked) != 1 || r.acked[0] != 3 || r.delay != 5*time.Millisecond {
		t.Fatal("partial and duplicate ACK", r, s.err)
	}
	st.onStreamFrameRetransmitted(6, 5, true)
	if len(r.retransmitted) != 1 || r.retransmitted[0] != 4 {
		t.Fatal("remaining frame header was counted", r)
	}
	if !ack(0, 11, true) || len(r.acked) != 2 || r.acked[1] != 4 || len(st.unackedFrameHeadersOffsets) != 0 || st.isWaitingForAcks() || s.stats.applicationDataAcked != 11 {
		t.Fatal("overlapping final ACK", r, s.err)
	}
	st.CloseReadSide()
	if st.ackListener != r || !s.closedStreamsCleanUpAlarm.isSet() {
		t.Fatal("listener released during the close callback")
	}
	s.closedStreamsCleanUpAlarm.fire()
	if st.ackListener != nil || st.decoder != nil || st.ClientStream() != nil {
		t.Fatal("stream retained the listener or decoder after cleanup")
	}
}

func TestSpdyWriteHeaderThreshold(t *testing.T) {
	s := activeTestSession(t)
	st := s.createTestSpdyStream(0)
	st.WriteOrBufferData(make([]byte, bufferedDataThreshold-2), false)
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	if ok := st.writeDataFrameHeader(1, false); ok || s.err != nil || len(st.unackedFrameHeadersOffsets) != 0 {
		t.Fatal("threshold equality must not consume an unforced header", ok, s.err)
	}
	if ok := st.writeDataFrameHeader(1, true); !ok || s.err != nil || len(st.unackedFrameHeadersOffsets) != 1 {
		t.Fatal("forced header", ok, s.err)
	}
	n := st.BufferedDataBytes()
	if bytes, fin := st.writeMemSlices([][]byte{{'x'}}, true, false); bytes != 0 || fin || s.err != nil || st.BufferedDataBytes() != n {
		t.Fatal("rejected slice queued a write", bytes, fin, s.err)
	}
	if bytes, fin := st.writeMemSlices(nil, true, false); bytes != 0 || !fin || s.err != nil || !st.finBuffered {
		t.Fatal("empty FIN", bytes, fin, s.err)
	}
}

func TestDetachedProxyDecoder(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	called := false
	st.setTestClientStream(func() {
		called = true
		data, err := st.peekTestRegion(0)
		if err != nil || string(data) != "late" || st.sequencer.isClosed() {
			t.Fatal("pending stream data", string(data), err)
		}
		st.sequencer.MarkConsumed(uint64(len(data)))
		if !st.sequencer.isClosed() {
			t.Fatal("final offset not observed synchronously")
		}
	}, nil)
	retry := errors.New("GOAWAY")
	st.ClientStream().OnError(retry)
	if st.ClientStream().(*testClientStream).err != retry {
		t.Fatal("handle did not detach")
	}
	if st.WriteSideClosed() || len(s.controlFrameManager.testFrames()) != 0 {
		t.Fatal("detached handle reset a live decoder")
	}
	st.OnStreamFrame(streamFrame{streamID: st.id, dataBuffer: []byte("late"), dataLength: 4, fin: true})
	if s.err != nil || !called {
		t.Fatal("late STREAM did not reach decoder", s.err)
	}
	st.ResetWithError(resetErrorFromIETF(0x10d))
	frames := s.controlFrameManager.testFrames()
	if !st.WriteSideClosed() ||
		len(frames) != 2 ||
		frames[0].typ != frameStopSending ||
		frames[1].typ != frameRSTStream || frames[0].stopSendingFrame.ietfErrorCode != 0x10d ||
		frames[1].rstStreamFrame.ietfErrorCode != 0x10d {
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
		st := s.createTestSpdyStream(4)
		qpack := newStream(6, s, true)
		s.ActivateStream(qpack)
		if state == "inflight" {
			st.WriteOrBufferBody([]byte{'x'}, false)
			if err := st.session.err; err != nil {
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
			qpack.WriteOrBufferData([]byte{3}, false)
			if err := qpack.session.err; err != nil {
				t.Fatal(err)
			}
			qpack.WriteOrBufferData([]byte{0x44}, false)
			if err := qpack.session.err; err != nil {
				t.Fatal(err)
			}
		}}
		st.setTestClientStream(func() {
			st.ResetWithError(resetErrorFromIETF(0x107))
			st.ResetWithError(resetErrorFromIETF(0x10e))
			s.closeConnection(qInvalidHeadersStreamData, "Trailers are malformed", sendConnectionClosePacket)
		}, nil)
		packet := peerPacket(t, s, 1, streamFrame{streamID: 4, dataLength: 8, dataBuffer: []byte("trailers")}.quicFrame())
		ok := s.onPacket(s.reader, packet, s.stats.start)
		e, closeErr := s.err.(*ConnectionError)
		if ok || !closeErr || e.internal != qInvalidHeadersStreamData || bundled != 1 || !writer.isWriteBlocked() {
			t.Fatal("packet callback", blocked, bundled, s.err)
		}
		// A completion posted during the read callback cannot run until
		// the next task. A blocked path discards the serialized close but
		// still records the frames accepted by the packet creator.
		wire := writer.finalPackets()
		if blocked {
			if string(writer.packet) != "pending" || len(wire) != 0 || !s.bufferedPackets.Empty() {
				t.Fatal("replaced an outstanding datagram or retained the close")
			}
			packets := &s.sentPacketManager.unackedPackets
			frames := packets.getTransmissionInfo(packets.largestSentPacket).retransmittableFrames
			if len(frames) != 1 || frames[0].typ != frameConnectionClose || frames[0].connectionCloseFrame.internal != qInvalidHeadersStreamData ||
				!s.controlFrameManager.willingToWrite() || qpack.BufferedDataBytes() != 2 {
				t.Fatal("blocked reset entered the close packet", state, frames)
			}
			continue
		}
		if len(wire) != 1 {
			t.Fatal("expected a single closing datagram", len(wire))
		}
		_, all := readApplicationFrames(t, s, wire[0])
		var frames []quicFrame
		for _, frame := range all {
			if frame.typ != frameAck {
				frames = append(frames, frame)
			}
		}
		if len(frames) != 4 ||
			frames[0].typ != frameStream || frames[0].streamFrame.streamID != 6 ||
			string(frames[0].streamFrame.dataBuffer) != "\x03\x44" ||
			frames[1].typ != frameStopSending || frames[1].stopSendingFrame.ietfErrorCode != 0x107 ||
			frames[2].typ != frameRSTStream || frames[2].rstStreamFrame.ietfErrorCode != 0x107 ||
			frames[3].typ != frameConnectionClose || frames[3].connectionCloseFrame.internal != qInvalidHeadersStreamData {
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
	s.ActivateStream(qpack)
	write := func(b []byte) {
		qpack.WriteOrBufferData(b, false)
		if err := qpack.session.err; err != nil {
			t.Fatal(err)
		}
	}
	s.application = &bundleApplication{write: func() {
		flush := qpack.ScopedPacketFlusher()
		defer flush()
		write([]byte{3})
		write([]byte{0x44})
	}}
	st.setTestClientStream(func() {
		st.ResetWithError(resetErrorFromIETF(0x107))
		write([]byte{0x44})
	}, nil)
	packet := peerPacket(t, s, 1, streamFrame{streamID: 4, dataLength: 7, dataBuffer: []byte("headers")}.quicFrame())
	ok := s.onPacket(s.reader, packet, s.stats.start)
	if !ok || string(writer.packet) != "pending" || !qpack.HasBufferedData() || len(writer.pending) != 0 {
		t.Fatal("overwrote busy writer or dropped nested write", s.err, qpack.BufferedDataBytes())
	}
	writer.onWriteComplete(datagramWrite{n: 7})
	// QuicSession::OnCanWrite drains the control frame manager before
	// writing the blocked decoder stream. All three bytes are pending.
	s.quicConnection.onCanWrite()
	if s.err != nil || len(writer.pending) != 1 || writer.batch != nil {
		t.Fatal("expected a single cancellation datagram", s.err)
	}
	_, all := readApplicationFrames(t, s, <-writer.pending)
	var frames []quicFrame
	for _, frame := range all {
		if frame.typ != frameAck {
			frames = append(frames, frame)
		}
	}
	if len(frames) != 3 || frames[0].typ != frameStopSending || frames[0].stopSendingFrame.streamID != 4 || frames[0].stopSendingFrame.ietfErrorCode != 0x107 ||
		frames[1].typ != frameRSTStream || frames[1].rstStreamFrame.streamID != 4 || frames[1].rstStreamFrame.ietfErrorCode != 0x107 ||
		frames[2].typ != frameStream || frames[2].streamFrame.streamID != 6 || frames[2].streamFrame.offset != 0 || string(frames[2].streamFrame.dataBuffer) != "\x03\x44\x44" {
		t.Fatal("unexpected cancellation", frames)
	}
	if qpack.HasBufferedData() || s.controlFrameManager.willingToWrite() || s.hasStreamWrites() {
		t.Fatal("incomplete cancellation")
	}
}

// Only a write drained before the terminal event may complete successfully.
func TestProxyWriteCompletionOrder(t *testing.T) {
	for _, closeBy := range []string{"stop", "goaway", "connection"} {
		for _, order := range []string{"write-first", "close-first", "partial", "continuation"} {
			t.Run(closeBy+"/"+order, func(t *testing.T) {
				s := activeTestSession(t)
				st := s.createTestSpdyStream(0)
				var calls int
				st.setTestClientStream(nil, func() {
					calls++
					if st.BufferedDataBytes() != 0 {
						t.Error("callback before drain")
					}
				})
				body := []byte("stop now")
				if order == "partial" {
					body = make([]byte, 4096)
				}
				if order == "continuation" {
					if ok := st.writeDataFrameHeader(uint64(len(body)+4), true); !ok || s.err != nil {
						t.Fatal(ok, s.err)
					}
					st.WriteOrBufferData(body, false)
					if err := st.session.err; err != nil {
						t.Fatal(err)
					}
				} else {
					st.WriteOrBufferBody(body, false)
					if s.err != nil || st.sendBuffer.streamOffset != uint64(len(body)+len(SerializeDataFrameHeader(uint64(len(body))))) {
						t.Fatal(st.sendBuffer.streamOffset, s.err)
					}
				}
				flush := func() {
					t.Helper()
					wire := s.quicConnection.captureOnCanWrite(s.stats.start)
					if s.err != nil || len(wire) == 0 {
						t.Fatal("missing write", s.err)
					}
				}
				if order != "close-first" {
					flush()
					if st.HasBufferedData() != (order == "partial") {
						t.Fatal("unexpected buffered data", st.BufferedDataBytes())
					}
				}
				if order == "continuation" {
					st.WriteOrBufferData([]byte("more"), false)
					if err := st.session.err; err != nil {
						t.Fatal(err)
					}
				}
				switch closeBy {
				case "stop":
					st.CancelRead(0x10c)
					if !st.onStopSending(resetErrorFromIETF(0x10c)) || st.session.err != nil {
						t.Fatal("STOP_SENDING", st.session.err)
					}
					s.cleanUpClosedStreams()
				case "goaway":
					st.ClientStream().OnError(errors.New("retry request"))
					// GOAWAY leaves the stream on the transport. A later drain
					// must not run the callback of an already detached handle.
					if order == "close-first" {
						flush()
					}
				case "connection":
					s.closeConnection(qInternalError, "closed", sendConnectionClosePacket)
				}
				want := 0
				if order == "write-first" || order == "continuation" {
					want = 1
				}
				terminated := s.err != nil
				if closeBy == "stop" {
					terminated = st.rstSent && st.writeSideClosed
				} else if closeBy == "goaway" {
					terminated = st.ClientStream().(*testClientStream).err != nil
				}
				if calls != want || !terminated {
					t.Fatalf("got %d callbacks, want %d, terminated %t", calls, want, terminated)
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
		var completed []uint32
		first.setTestClientStream(nil, func() {
			completed = append(completed, first.ID())
			first.ResetWithError(resetErrorFromIETF(0x10c))
		})
		next.setTestClientStream(nil, func() { completed = append(completed, next.ID()) })
		if blocked {
			s.writer = &chromiumPacketWriter{forceWriteBlocked: true, pending: make(chan []byte, 1)}
		}
		for _, st := range []*Stream{first, next} {
			st.WriteOrBufferData([]byte("body"), false)
			if err := st.session.err; err != nil {
				t.Fatal(err)
			}
		}
		if blocked {
			s.writer.forceWriteBlocked = false
			defer s.writer.releaseBatch()
		}
		var delivered []uint32
		for i := 0; i < 4 && len(completed) < 2; i++ {
			// The blocked list schedules the next write on the send alarm.
			s.alarms.fireAlarms()
			if s.err != nil {
				t.Fatal(s.err)
			}
			var packets [][]byte
			if blocked {
				s.quicConnection.onCanWrite()
				if s.err != nil || len(s.writer.pending) != 1 {
					t.Fatalf("blocked writer did not submit batch %d: %v", i, s.err)
				}
				first := <-s.writer.pending
				if b := s.writer.batch; b != nil {
					for j := 0; j < b.count; j++ {
						packets = append(packets, b.packet(j))
					}
				} else {
					packets = append(packets, first)
				}
			} else {
				wire := s.quicConnection.captureOnCanWrite(s.stats.start)
				if s.err != nil || len(wire) == 0 {
					t.Fatalf("datagram %d: %d bytes, %v", i, len(wire), s.err)
				}
				packets = append(packets, wire)
			}
			for _, datagram := range packets {
				_, frames := readApplicationFrames(t, s, datagram)
				for _, frame := range frames {
					if frame.typ == frameStream {
						if string(frame.streamFrame.dataBuffer) != "body" {
							t.Fatalf("stream %d: %q", frame.streamFrame.streamID, frame.streamFrame.dataBuffer)
						}
						delivered = append(delivered, frame.streamFrame.streamID)
					}
				}
			}
			if blocked {
				s.writer.onWriteComplete(datagramWrite{})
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
		st := s.createTestSpdyStream(0)
		calls := 0
		st.setTestClientStream(nil, func() {
			calls++
			if calls == 1 {
				if blocked {
					st.flowController.sendWindowOffset = st.sendBuffer.streamBytesWritten
				}
				st.WriteOrBufferBody([]byte{'b'}, false)
				if err := st.session.err; err != nil {
					t.Error(err)
				}
			} else if calls == 2 {
				st.ResetWithError(resetErrorFromIETF(0x10c))
			}
		})
		st.WriteOrBufferBody([]byte{'a'}, false)
		if err := st.session.err; err != nil {
			t.Fatal(err)
		}
		s.quicConnection.captureOnCanWrite(s.stats.start)
		if s.err != nil {
			t.Fatal(s.err)
		}
		if calls != 1 || st.HasBufferedData() != blocked {
			t.Fatalf("unexpected nested write: blocked=%t, %d callbacks", blocked, calls)
		}
		want := 1
		if blocked {
			st.onWindowUpdateFrame(windowUpdateFrame{maxData: 64})
			if err := st.session.err; err != nil {
				t.Fatal(err)
			}
			s.quicConnection.captureOnCanWrite(s.stats.start)
			if s.err != nil {
				t.Fatal(s.err)
			}
			want++
		}
		if calls != want || st.rstSent != blocked || st.sendBuffer.streamBytesWritten != 6 {
			t.Fatalf("blocked=%v: %d callbacks, %d bytes, reset %t", blocked, calls, st.sendBuffer.streamBytesWritten, st.rstSent)
		}
	}
}
