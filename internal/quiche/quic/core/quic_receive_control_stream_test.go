package core

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

// Record consumption at the sequencer boundary without replacing the
// control stream's receive buffer or decoder.
type controlInput struct {
	streamFrameHandler
	markConsumed func(uint64)
}

func (s *controlInput) addBytesConsumed(n uint64) {
	s.markConsumed(n)
	s.streamFrameHandler.addBytesConsumed(n)
}

func deliverControl(stream *Stream, region []byte) {
	if len(region) == 0 || stream.session.err != nil {
		return
	}
	seq := &stream.sequencer
	seq.onStreamFrame(NewStreamFrame(stream.id, false, seq.highestOffset, region))
}

type controlObserver struct {
	*SpdySession
	goaways   []uint64
	origins   []OriginFrame
	hints     []AcceptCHFrame
	alpsHints []AcceptCHFrame
}

func (o *controlObserver) OnHttp3GoAway(id uint64) {
	o.SpdySession.OnHttp3GoAway(id)
	if o.IsConnected() {
		o.goaways = append(o.goaways, id)
	}
}
func (o *controlObserver) OnOriginFrame(frame OriginFrame) {
	o.origins = append(o.origins, frame)
}
func (o *controlObserver) OnAcceptCHFrame(frame AcceptCHFrame) {
	o.hints = append(o.hints, frame)
}

func (o *controlObserver) OnAcceptCHFrameReceivedViaAlps(frame AcceptCHFrame) {
	o.alpsHints = append(o.alpsHints, frame)
}

func requireSessionError(t *testing.T, s *SpdySession, code QuicErrorCode, detail string) {
	t.Helper()
	if frame, ok := s.Err().(*ConnectionError); !ok || frame.internal != code || frame.Reason != detail {
		t.Fatalf("session error %#v, want %d %q", s.Err(), code, detail)
	}
}

func TestH3ControlStream(t *testing.T) {
	origin := OriginFrame{[]string{"https://a.example", "https://b.example:8443"}}
	accept := AcceptCHFrame{[]AcceptCHPair{{"https://a.example", "sec-ch-ua"}}}
	settings := SerializeSettingsFrame(SettingsFrame{
		SettingsQpackMaxTableCapacity: 4096, SettingsEnableConnectProtocol: 1,
		SettingsH3Datagram: 1, SettingsQpackBlockedStreams: 16, SettingsMaxFieldSectionSize: 65535,
		0x42: 77,
	})
	wire := bytes.Join([][]byte{
		settings, SerializeOriginFrame(origin), SerializeOriginFrame(origin),
		SerializeAcceptCHFrame(accept), SerializeMetadataFrameHeader(0), httpHex("210165"),
		SerializePriorityUpdateFrame(PriorityUpdateFrame{0, "u=1, i"}),
		SerializeGoAwayFrame(GoAwayFrame{12}), SerializeGoAwayFrame(GoAwayFrame{12}),
		SerializeGoAwayFrame(GoAwayFrame{4}),
	}, nil)
	// ORIGIN yields out of HttpDecoder first. ReceiveControlStream must
	// continue decoding the tail of the very same readable region.
	for _, fragment := range []int{1, 9, len(wire)} {
		s := newTestSpdySession(1 << 18)
		o := controlObserver{SpdySession: s}
		stream := newReceiveControlStream(newPendingStream(3, s.Session), &o)
		for in := wire; len(in) != 0; {
			n := fragment
			if n > len(in) {
				n = len(in)
			}
			deliverControl(stream.Stream, in[:n])
			in = in[n:]
		}
		if s.Err() != nil || !s.SettingsReceived || !s.GoAwayReceived() || *s.lastReceivedHTTP3GoAwayID != 4 ||
			!s.AllowExtendedConnect || s.HTTPDatagramSupport != DatagramRFC || s.MaxOutboundHeaderListSize != 65535 ||
			s.Encoder.MaximumBlockedStreams() != 16 || s.Encoder.MaximumDynamicTableCapacity() != 4096 {
			t.Fatalf("fragment %d state %+v", fragment, s)
		}
		if !bytes.Equal(s.cryptoStream.receivedApplicationState, settings) || !reflect.DeepEqual(o.goaways, []uint64{12, 12, 4}) ||
			!reflect.DeepEqual(o.origins, []OriginFrame{origin, origin}) || !reflect.DeepEqual(o.hints, []AcceptCHFrame{accept}) {
			t.Fatalf("fragment %d callbacks %#v", fragment, o)
		}
		// GOAWAY(8) closes the session. GOAWAY(0) must not trigger a retry.
		deliverControl(stream.Stream, append(SerializeGoAwayFrame(GoAwayFrame{8}), SerializeGoAwayFrame(GoAwayFrame{0})...))
		requireSessionError(t, s, qHTTPGoawayIDLargerThanPrevious, "GOAWAY received with ID 8 greater than previously received ID 4")
		if len(stream.sequencer.GetReadableRegion()) != 0 || len(o.goaways) != 3 {
			t.Fatalf("remaining bytes %x, GOAWAY callbacks %v", stream.sequencer.GetReadableRegion(), o.goaways)
		}
	}
}

func TestH3QpackUnblockAfterConnectionClose(t *testing.T) {
	for _, tc := range []struct {
		name, instructions string
		code               QuicErrorCode
		detail             string
	}{
		{"encoder", "ff2400", QuicErrorCode(qpack.EncoderStreamInvalidStaticEntry), "Encoder stream error: Invalid static table entry."},
		{"other request", "", qQPACKDecompressionFailed, "Error decoding headers on stream 0: Invalid relative index."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestSpdySession(1 << 18)
			var first, second headerObserver
			// Both requests wait for the first insert. The first request
			// uses an invalid index. The second would deliver :status 103.
			first.newStream(t, s, 0)
			second.newStream(t, s, 4)
			first.deliver(httpHex("0103020081"))
			second.deliver(httpHex("0103020080"))
			if !first.BlockedOnDecodingHeaders() || !second.BlockedOnDecodingHeaders() {
				t.Fatal("both requests must be blocked before the insert")
			}
			stream := newQpackReceiveStream(newPendingStream(7, s.Session), s.Decoder.EncoderStreamReceiver())
			// Place the error in the first region and a capacity update in
			// the next. A session close does not stop this static stream.
			data := httpHex("3fe101" + tc.instructions + "d903313033")
			wire := append(bytes.Repeat([]byte{0x20}, blockSizeBytes-len(data)), data...)
			deliverControl(stream.Stream, append(wire, 0x20))
			requireSessionError(t, s, tc.code, tc.detail)
			if len(stream.sequencer.GetReadableRegion()) != 0 || second.block != nil || second.unblocked != 0 {
				t.Fatalf("remaining bytes %x, late headers %v, resumes %d", stream.sequencer.GetReadableRegion(), second.block, second.unblocked)
			}
			first.destroy()
			second.destroy()
			s.Close()
		})
	}
}

func TestH3ControlStreamErrors(t *testing.T) {
	for _, tt := range []struct {
		wire   string
		code   QuicErrorCode
		detail string
	}{
		{"0000", qHTTPFrameUnexpectedOnControlStream, "Invalid frame type 0 received on control stream."},
		{"04000100", qHTTPFrameUnexpectedOnControlStream, "Invalid frame type 1 received on control stream."},
		{"04000d0100", qHTTPFrameUnexpectedOnControlStream, "Invalid frame type 13 received on control stream."},
		{"2100", qHTTPMissingSettingsFrame, "First frame received on control stream is type 33, but it must be SETTINGS."},
		{"04000400", qHTTPInvalidFrameSequenceOnControlStream, "SETTINGS frame can only be received once."},
		{"040207", qNoError, ""},
		// The original ValidateFrameType narrows unknown frame types to int.
		{"c00000010000000000", qHTTPFrameUnexpectedOnControlStream, "Invalid frame type 0 received on control stream."},
		{"0400c00000010000000100", qHTTPFrameUnexpectedOnControlStream, "Invalid frame type 1 received on control stream."},
		{"c00000010000000400", qNoError, ""},
		{"0400c00000010000000400", qHTTPInvalidFrameSequenceOnControlStream, "SETTINGS frame can only be received once."},
		{"c0000001ffffffff00", qHTTPMissingSettingsFrame, "First frame received on control stream is type -1, but it must be SETTINGS."},
		{"04020403", qHTTPReceiveSPDYSetting, "received HTTP/2 specific setting in HTTP/3 session: 4"},
		{"04023302", qHTTPInvalidSettingValue, "Received SETTINGS_H3_DATAGRAM with invalid value 2"},
		{"04020802", qHTTPInvalidSettingValue, "Received SETTINGS_ENABLE_CONNECT_PROTOCOL with invalid value 2"},
		{"0400070102", qHTTPGoawayInvalidStreamID, "GOAWAY with invalid stream ID"},
		{"0400800f070002002c", qInvalidPriorityUpdate, "Invalid PRIORITY_UPDATE frame payload."},
	} {
		t.Run(tt.wire, func(t *testing.T) {
			s := newTestSpdySession(1 << 18)
			st := newReceiveControlStream(newPendingStream(3, s.Session), s)
			deliverControl(st.Stream, httpHex(tt.wire))
			if tt.code == qNoError {
				if s.Err() != nil || s.SettingsReceived {
					t.Fatalf("unexpected session state %+v", s)
				}
				return
			}
			requireSessionError(t, s, tt.code, tt.detail)
			deliverControl(st.Stream, httpHex("0400"))
			requireSessionError(t, s, tt.code, tt.detail)
		})
	}
}

func TestH3UnidirectionalStreamType(t *testing.T) {
	id := uint32(3)
	start := func(s *SpdySession, typ uint64) *Stream {
		t.Helper()
		w := newWriter(make([]byte, 8))
		if !w.WriteVarInt62(typ) {
			t.Fatal(typ)
		}
		pending := newPendingStream(id, s.Session)
		id += 4
		pending.onStreamFrame(streamFrame{streamID: pending.id, dataBuffer: w.Data(), dataLength: uint16(len(w.Data()))})
		if err := pending.session.err; err != nil {
			t.Fatal(err)
		}
		return s.processReadUnidirectionalPendingStream(pending)
	}
	s := newTestSpdySession(1 << 18)
	s.useTestTransport(t)
	for _, typ := range []uint64{4, 0x21, WebTransportUnidirectionalStream, 1 << 61} {
		if start(s, typ) != nil || s.Err() != nil {
			t.Fatalf("unrecognized type %d closed session %v", typ, s.Err())
		}
	}
	if start(s, ServerPushStream) != nil {
		t.Fatal("accepted push")
	}
	requireSessionError(t, s, qHTTPReceiveServerPush, "Received server push stream")
	for typ, name := range map[uint64]string{ControlStream: "Control", QpackEncoderStream: "QPACK encoder", QpackDecoderStream: "QPACK decoder"} {
		s := newTestSpdySession(1 << 18)
		s.useTestTransport(t)
		if start(s, typ) == nil || start(s, typ) != nil {
			t.Fatal(name)
		}
		requireSessionError(t, s, qHTTPDuplicateUnidirectionalStream, name+" stream is received twice.")
	}
}

func TestH3ResumedSettings(t *testing.T) {
	for _, tt := range []struct {
		id           uint64
		name, change string
	}{
		{SettingsMaxFieldSectionSize, "SETTINGS_MAX_FIELD_SECTION_SIZE", "Server sent an SETTINGS_MAX_FIELD_SECTION_SIZE: 31 which reduces current value: 32"},
		{SettingsQpackBlockedStreams, "SETTINGS_QPACK_BLOCKED_STREAMS", "Server sent an SETTINGS_QPACK_BLOCKED_STREAMS: 31 which reduces current value: 32"},
		{SettingsQpackMaxTableCapacity, "SETTINGS_QPACK_MAX_TABLE_CAPACITY", "Server sent an SETTINGS_QPACK_MAX_TABLE_CAPACITY: 31 while current value is: 32"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, rejected := range []bool{false, true} {
				for _, newSettings := range []SettingsFrame{{tt.id: 32}, {tt.id: 31}, {}} {
					s := newTestSpdySession(1 << 18)
					if !s.ResumeApplicationState(SerializeSettingsFrame(SettingsFrame{tt.id: 32})) || s.Err() != nil || s.SettingsReceived {
						t.Fatalf("resume %+v", s)
					}
					s.wasZeroRTTRejected = rejected
					ok := s.OnSettingsFrame(newSettings)
					if newSettings[tt.id] == 32 || rejected && len(newSettings) == 0 {
						if !ok || s.Err() != nil || !s.SettingsReceived {
							t.Fatalf("settings %+v", s)
						}
						continue
					}
					if ok || s.SettingsReceived {
						t.Fatalf("accepted %v", newSettings)
					}
					switch {
					case rejected:
						requireSessionError(t, s, qHTTPZeroRTTRejectionSettingsMismatch, "Server rejected 0-RTT, aborting because "+tt.change)
					case len(newSettings) == 0:
						requireSessionError(t, s, qHTTPZeroRTTResumptionSettingsMismatch, "Server accepted 0-RTT but omitted non-default "+tt.name)
					default:
						requireSessionError(t, s, qHTTPZeroRTTResumptionSettingsMismatch, tt.change)
					}
				}
			}
		})
	}
	s := newTestSpdySession(1 << 18)
	if s.ResumeApplicationState(httpHex("040201")) {
		t.Fatal("resumed truncated SETTINGS")
	}
}

func TestH3ResumedFieldSectionSize(t *testing.T) {
	// QUICHE stores the 62-bit setting as size_t before comparing it on resumption.
	s := newTestSpdySession(1 << 18)
	value := uint64(1<<32 | 32)
	if !s.ResumeApplicationState(SerializeSettingsFrame(SettingsFrame{SettingsMaxFieldSectionSize: value})) {
		t.Fatal("could not restore the field section limit")
	}
	if got := s.OnSettingsFrame(SettingsFrame{SettingsMaxFieldSectionSize: 32}); got != (uint(value) == 32) {
		t.Fatalf("restored %d, OnSettingsFrame returned %v", uint(value), got)
	}
}

func TestH3ResumedSettingsIncrease(t *testing.T) {
	// A nonzero QPACK table maximum fixes the modulus used to encode the
	// Required Insert Count. It cannot increase, even after 0-RTT rejection.
	for _, rejected := range []bool{false, true} {
		for _, remembered := range []uint64{0, 32} {
			for _, id := range []uint64{SettingsQpackMaxTableCapacity, SettingsQpackBlockedStreams, SettingsMaxFieldSectionSize} {
				s := newTestSpdySession(1 << 18)
				if !s.ResumeApplicationState(SerializeSettingsFrame(SettingsFrame{id: remembered})) || s.Err() != nil {
					t.Fatal("could not restore SETTINGS")
				}
				s.wasZeroRTTRejected = rejected
				settings := SettingsFrame{id: 33}
				ok := s.OnSettingsFrame(settings)
				if id == SettingsQpackMaxTableCapacity && remembered != 0 {
					if ok || s.SettingsReceived || s.cryptoStream.receivedApplicationState != nil || s.Encoder.MaximumDynamicTableCapacity() != remembered {
						t.Fatal("accepted a changed QPACK maximum")
					}
					detail := "Server sent an SETTINGS_QPACK_MAX_TABLE_CAPACITY: 33 while current value is: 32"
					if rejected {
						requireSessionError(t, s, qHTTPZeroRTTRejectionSettingsMismatch, "Server rejected 0-RTT, aborting because "+detail)
					} else {
						requireSessionError(t, s, qHTTPZeroRTTResumptionSettingsMismatch, detail)
					}
					continue
				}
				if !ok || s.Err() != nil || !s.SettingsReceived || !bytes.Equal(s.cryptoStream.receivedApplicationState, SerializeSettingsFrame(settings)) {
					t.Fatalf("setting %#x from %d to 33: %v", id, remembered, s.Err())
				}
			}
		}
	}
}

func TestH3ALPS(t *testing.T) {
	for _, tt := range []struct{ wire, detail string }{
		{"0000", "DATA frame forbidden"},
		{"0100", "HEADERS frame forbidden"},
		{"070100", "GOAWAY frame forbidden"},
		{"0d0100", "MAX_PUSH_ID frame forbidden"},
		{"800f0700020069", "PRIORITY_UPDATE frame forbidden"},
		{"404d00", "METADATA frame forbidden"},
		{"0c00", ""},
		{"0c0100", "Unable to read ORIGIN origin."},
		{"04000400", "multiple SETTINGS frames"},
		{"040201", "incomplete HTTP/3 frame"},
		{"04020501", "error parsing setting"},
	} {
		s := newTestSpdySession(1 << 18)
		if got := s.OnAlpsData(httpHex(tt.wire)); got != tt.detail {
			t.Fatalf("%s got %q, want %q", tt.wire, got, tt.detail)
		}
	}
	s := newTestSpdySession(1 << 18)
	frame := AcceptCHFrame{[]AcceptCHPair{{"https://a.example", "sec-ch-ua"}, {"https://b.example", "sec-ch-ua-platform"}}}
	settings := SettingsFrame{SettingsQpackMaxTableCapacity: 4096, SettingsMaxFieldSectionSize: 512}
	o := controlObserver{SpdySession: s}
	wire := bytes.Join([][]byte{httpHex("2102aabb"), SerializeSettingsFrame(settings), SerializeAcceptCHFrame(frame)}, nil)
	s.ControlStreamVisitor = &o
	if err := s.OnAlpsData(wire); err != "" || s.SettingsReceived || s.MaxOutboundHeaderListSize != 512 ||
		len(o.hints) != 0 || !reflect.DeepEqual(o.alpsHints, []AcceptCHFrame{frame}) {
		t.Fatalf("ALPS %q %+v %#v", err, s, o.alpsHints)
	}
	if !s.OnSettingsFrame(settings) || !s.SettingsReceived {
		t.Fatalf("SETTINGS after ALPS %v", s.Err())
	}
}

func TestH3SettingsForUnnegotiatedProtocols(t *testing.T) {
	for _, id := range []uint64{SettingsH3DatagramDraft04, SettingsWebTransDraft00, SettingsWebTransMaxSessionsDraft07} {
		for _, value := range []uint64{0, 1, 2, 1<<62 - 1} {
			s := newTestSpdySession(1 << 18)
			if !s.OnSettingsFrame(SettingsFrame{id: value}) || s.Err() != nil || !s.SettingsReceived ||
				s.AllowExtendedConnect || s.HTTPDatagramSupport != DatagramNone {
				t.Fatalf("setting %#x=%d unexpectedly changed session %+v", id, value, s)
			}
		}
	}
}

func TestH3DatagramSettingsAcrossHandshake(t *testing.T) {
	s := newTestSpdySession(1 << 18)
	if DatagramNone != 0 || DatagramDraft04 != 1 || DatagramRFC != 2 || DatagramRFCAndDraft04 != 3 {
		t.Fatal("unexpected HTTP datagram enum")
	}
	if s.localHTTPDatagramSupport() != DatagramRFC || s.settings[SettingsH3Datagram] != 1 || s.HTTPDatagramSupport != DatagramNone {
		t.Fatalf("initial state %+v", s)
	}
	if _, draft := s.settings[SettingsH3DatagramDraft04]; draft {
		t.Fatal("sent draft datagram setting")
	}
	if err := s.OnAlpsData(SerializeSettingsFrame(SettingsFrame{SettingsH3Datagram: 1})); err != "" || s.HTTPDatagramSupport != DatagramRFC {
		t.Fatalf("ALPS %q %+v", err, s)
	}
	// A zero only leaves the negotiated state unchanged. Unsupported draft
	// values are ignored before the bool validation.
	if !s.OnSettingsFrame(SettingsFrame{SettingsH3Datagram: 0, SettingsH3DatagramDraft04: 2}) || s.HTTPDatagramSupport != DatagramRFC || s.Err() != nil {
		t.Fatalf("final state %+v", s)
	}
}

func TestHTTP3ControlStreamConsumption(t *testing.T) {
	s := newTestSpdySession(1 << 18)
	observer := controlObserver{SpdySession: s}
	stream := newReceiveControlStream(newPendingStream(3, s.Session), &observer)
	settings := SerializeSettingsFrame(SettingsFrame{})
	origin := SerializeOriginFrame(OriginFrame{Origins: []string{"https://proxy.example"}})
	valid := append(settings, origin...)
	// ORIGIN pauses ProcessInput. It is followed by DATA, forbidden on
	// this stream, and an unread tail whose bytes must not be credited.
	data := append(valid, 0, 3, 'a', 'b', 'c')
	var credits []uint64
	input := controlInput{streamFrameHandler: stream}
	input.markConsumed = func(n uint64) {
		if len(observer.origins) != 1 {
			t.Fatal("control stream credit returned before ORIGIN")
		}
		credits = append(credits, n)
	}
	stream.sequencer.stream = &input
	deliverControl(stream.Stream, data)
	if frame, ok := s.Err().(*ConnectionError); !ok || frame.InternalCode() != uint32(HTTPFrameUnexpectedOnControlStream) {
		t.Fatalf("control stream error %+v", s.Err())
	}
	if tail := stream.sequencer.GetReadableRegion(); string(tail) != "abc" {
		t.Fatalf("unconsumed tail %q", tail)
	}
	if len(credits) != 2 || credits[0] != uint64(len(valid)) || credits[1] != 2 {
		t.Fatalf("credits %v, want [%d 2]", credits, len(valid))
	}
}
