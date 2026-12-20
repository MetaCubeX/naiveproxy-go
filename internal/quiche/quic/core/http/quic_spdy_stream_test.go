package http

import (
	"bytes"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

func TestH3RequestStreamFrameErrors(t *testing.T) {
	for _, tt := range []struct {
		wire   string
		code   ErrorCode
		detail string
	}{
		{"", HTTPInvalidFrameSequenceOnSpdyStream, "Received FIN before finishing receiving HTTP headers."},
		{"010300", HTTPInvalidFrameSequenceOnSpdyStream, "Received FIN before finishing receiving HTTP headers."},
		{"000161", HTTPInvalidFrameSequenceOnSpdyStream, "Unexpected DATA frame received."},
		{"01030000d9010200000000", HTTPInvalidFrameSequenceOnSpdyStream, "Unexpected DATA frame received."},
		{"01030000d9010200000100", HTTPInvalidFrameSequenceOnSpdyStream, "HEADERS frame received after trailing HEADERS."},
		{"01030000d901030000d9", InvalidHeadersStreamData, "Trailers are malformed"},
		{"0100", QpackDecompressionFailed, "Error decoding headers on stream 12: Incomplete header data prefix."},
		{"0103000080", QpackDecompressionFailed, "Error decoding headers on stream 12: Invalid relative index."},
		{"01030000d9010100", QpackDecompressionFailed, "Error decoding trailers on stream 12: Incomplete header data prefix."},
		{"0d0100", HTTPFrameUnexpectedOnSpdyStream, "Max Push Id frame received on data stream"},
		{"070100", HTTPFrameUnexpectedOnSpdyStream, "Goaway frame received on data stream"},
		{"0400", HTTPFrameUnexpectedOnSpdyStream, "Settings frame received on data stream"},
		{"800f0700020069", HTTPFrameUnexpectedOnSpdyStream, "Priority update frame received on data stream"},
		{"0c00", HTTPFrameUnexpectedOnSpdyStream, "ORIGIN frame received on data stream"},
		{"408900", HTTPFrameUnexpectedOnSpdyStream, "ACCEPT_CH frame received on data stream"},
	} {
		t.Run(tt.wire, func(t *testing.T) {
			for _, singleByte := range []bool{false, true} {
				s := newTestSpdySession(1 << 18)
				var o headerObserver
				o.newStream(s, 12)
				in := unhex(tt.wire)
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
		name, value    string
		maxBytes, code uint64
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
		st := o.newStream(s, 0)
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
		if s.Err != nil || st.ResetCode != tt.code || (o.block == nil) != (tt.code != 0) {
			t.Fatalf("%q %q maximum %d reset %#x, want %#x, error %v", tt.name, tt.value, tt.maxBytes, st.ResetCode, tt.code, s.Err)
		}
	}
}

func TestOversizedTrailersAfterHeaders(t *testing.T) {
	for _, fin := range []bool{false, true} {
		s := newTestSpdySession(42)
		var o headerObserver
		stream := o.newStream(s, 4)
		o.deliver(unhex("01030000d9")) // :status 200, exactly 42 bytes
		o.fin = fin
		o.deliver(unhex("01040000d9c2")) // oversized, illegal :status in trailers
		if stream.ResetCode != HeadersTooLarge || o.trailers != nil {
			t.Fatalf("FIN %t reset %#x, trailers %+v", fin, stream.ResetCode, o.trailers)
		}
		// OnStreamHeaderList tests IsDoneReading after the size reset.
		// Only the FIN case with no outstanding body skips trailer parsing.
		if !fin {
			requireSessionError(t, s, InvalidHeadersStreamData, "Trailers are malformed")
		} else if s.Err != nil {
			t.Fatal(s.Err)
		}
	}
}

func TestOversizedTrailersResetDuringDecode(t *testing.T) {
	for _, unreadBody := range []bool{false, true} {
		for _, fin := range []bool{false, true} {
			s := newTestSpdySession(42)
			var o headerObserver
			st := o.newStream(s, 4)
			o.deliver(unhex("01030000d9")) // :status 200, exactly 42 bytes
			if unreadBody {
				o.deliver(unhex("000161"))
			}
			o.available = 0
			o.fin = fin
			// x: 0123456789 costs 43 bytes. Reset stops the decoder
			// before the next call to PeekRegion can return EOF.
			o.deliver(unhex("010f000021780a30313233343536373839"))
			if s.Err != nil || st.ResetCode != HeadersTooLarge {
				t.Fatalf("unread %t FIN %t: reset %#x, error %v", unreadBody, fin, st.ResetCode, s.Err)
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
	headers := unhex("01030000d9")
	before := unhex("0003616263")
	between := unhex("404d01642101650000")
	after := unhex("00026667")
	trailers := unhex("0106000021780179")
	wire := bytes.Join([][]byte{headers, before, between, after, trailers}, nil)
	for _, fragment := range []int{len(wire), 1, 9} {
		s := newTestSpdySession(1 << 18)
		var o headerObserver
		st := o.newStream(s, 0)
		for in := wire; len(in) != 0; {
			n := fragment
			if n > len(in) {
				n = len(in)
			}
			if got := o.deliver(in[:n]); got != n {
				t.Fatalf("consumed %d/%d %v", got, n, s.Err)
			}
			in = in[n:]
		}
		o.onFin()
		if s.Err != nil || st.ResetCode != 0 || !st.FinishedReadingHeaders() || o.trailers == nil || !st.HasBytesToRead() {
			t.Fatalf("response state %+v %v", st, s.Err)
		}
		if it := o.trailers.Find("x"); it == nil || it.Value() != "y" {
			t.Fatalf("trailers %+v", headerblock.Consolidated(o.trailers))
		}
		read := func(want string, expected int) {
			t.Helper()
			dst := make([]byte, len(want))
			if n := st.Readv(dst); n != len(want) || string(dst) != want || o.consumed != uint64(expected) {
				t.Fatalf("body %q of %d, credits %d, want %q and %d", dst, n, o.consumed, want, expected)
			}
		}
		read("", len(headers)+2)
		read("ab", len(headers)+4)
		read("c", len(headers)+len(before)+len(between)+2)
		if st.IsDoneReading() || o.ReadState().SequencerClosed {
			t.Fatal("FIN completed the body before the final DATA was consumed")
		}
		read("fg", len(wire))
		if st.HasBytesToRead() {
			t.Fatal("pending body")
		}
		if st.IsDoneReading() || st.FinishedReadingTrailers(true) {
			t.Fatal("returning flow control credit consumed trailers")
		}
		st.MarkTrailersConsumed()
		if st.FinishedReadingTrailers(false) || !st.IsDoneReading() {
			t.Fatal("expected EOF only after FIN, body and trailer consumption")
		}
	}
}

func TestH3CancelBlockedHeaders(t *testing.T) {
	for _, fin := range []bool{false, true} {
		s := newTestSpdySession(1 << 18)
		var o headerObserver
		var instructions capturedStream
		s.Decoder.SetStreamSenderDelegate(qpack.NewSendStream(&instructions, QpackDecoderStream))
		st := o.newStream(s, 8)
		s.Decoder.EncoderStreamReceiver().Decode(unhex("3fe11f"))
		prefix := unhex("01040280d910")
		combined := append(prefix, unhex("000161")...)
		if n := o.deliver(combined); n != len(prefix) || !st.BlockedOnDecodingHeaders() {
			t.Fatalf("not blocked after %d bytes, error %v", n, s.Err)
		}
		if fin {
			o.onFin()
		}
		st.ResetWithError(StreamCancelled)
		if (st.qpackDecodedHeadersAccumulator != nil) != fin {
			t.Fatalf("FIN %v observer lifetime did not follow ResetWithError", fin)
		}
		st.OnClose()
		if st.qpackDecodedHeadersAccumulator != nil || st.BlockedOnDecodingHeaders() {
			t.Fatal("OnClose retained a blocked header observer")
		}
		s.Decoder.FlushDecoderStream()
		var want []byte
		if !fin {
			want = unhex("0348")
		}
		if !bytes.Equal(instructions.Bytes(), want) {
			t.Fatalf("FIN %v decoder %x, want %x", fin, instructions.Bytes(), want)
		}
		s.Decoder.EncoderStreamReceiver().Decode(unhex("6eac72486aa6593eab2ad616ba3d7f0131"))
		if o.deliver(combined) != 0 || o.block != nil || o.unblocked != 0 || s.Err != nil {
			t.Fatalf("cancelled stream received headers %v", s.Err)
		}
		s.Decoder.Close()
	}
}

func TestH3PeerResetThenLocalReset(t *testing.T) {
	for _, fin := range []bool{false, true} {
		s := newTestSpdySession(1 << 18)
		var o headerObserver
		var instructions capturedStream
		s.Decoder.SetStreamSenderDelegate(qpack.NewSendStream(&instructions, QpackDecoderStream))
		st := o.newStream(s, 8)
		s.Decoder.EncoderStreamReceiver().Decode(unhex("3fe11f"))
		o.deliver(unhex("01040280d910"))
		if !st.BlockedOnDecodingHeaders() {
			t.Fatal("expected a blocked header section")
		}
		if fin {
			o.onFin()
		}
		st.OnStreamReset()
		if (st.qpackDecodedHeadersAccumulator != nil) != fin {
			t.Fatalf("FIN %v observer lifetime did not follow OnStreamReset", fin)
		}
		// A local Disconnect can reset the other half independently.
		// Both paths check fin_received before emitting cancellation.
		st.ResetWithError(StreamCancelled)
		st.OnClose()
		s.Decoder.FlushDecoderStream()
		var want []byte
		if !fin {
			want = unhex("034848")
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
	st := o.newStream(s, 8)
	s.Decoder.EncoderStreamReceiver().Decode(unhex("3fe11f"))
	prefix := unhex("01040280d910")
	combined := append(prefix, unhex("0003616263")...)
	if n := o.deliver(combined); n != len(prefix) || !st.BlockedOnDecodingHeaders() || o.available != 0 {
		t.Fatalf("before unblock consumed %d notifications %d", n, o.available)
	}
	s.Decoder.EncoderStreamReceiver().Decode(unhex("6eac72486aa6593eab2ad616ba3d7f0131"))
	if s.Err != nil || st.BlockedOnDecodingHeaders() || o.unblocked != 1 || o.available != 1 ||
		st.SequencerOffset() != uint64(len(combined)) || o.consumed != uint64(len(combined)-3) {
		t.Fatalf("unblock state %+v session error %v", o, s.Err)
	}
	var data [3]byte
	if n := st.Readv(data[:]); n != len(data) || string(data[:]) != "abc" || o.consumed != uint64(len(combined)) {
		t.Fatalf("body %q, consumed %d", data, o.consumed)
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
		st := o.newStream(s, 4)
		var ok bool
		if end {
			ok = st.OnHeadersFrameEnd()
		} else {
			ok = st.OnHeadersFramePayload([]byte{0})
		}
		if ok {
			t.Fatal("accepted a header without its accumulator")
		}
		requireSessionError(t, s, InternalError, "Error decoding headers on stream 4: qpack_decoded_headers_accumulator_ is nullptr")
	}
}
