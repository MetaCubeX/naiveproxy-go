package http

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

type controlInput struct {
	region       []byte
	markConsumed func(uint64)
}

func (s *controlInput) GetReadableRegion() []byte {
	return s.region
}

func (s *controlInput) MarkConsumed(n uint64) {
	s.region = s.region[n:]
	if s.markConsumed != nil {
		s.markConsumed(n)
	}
}

func (s *controlInput) deliver(stream ReceiveStream, region []byte) {
	s.region = region
	stream.OnDataAvailable()
}

type controlObserver struct {
	state     []byte
	goaways   []uint64
	origins   []OriginFrame
	hints     []AcceptCHFrame
	alpsHints []AcceptCHFrame
}

func (o *controlObserver) OnApplicationState(b []byte) { o.state = b }
func (o *controlObserver) OnHttp3GoAway(id uint64)     { o.goaways = append(o.goaways, id) }
func (o *controlObserver) OnOriginFrame(frame OriginFrame) {
	o.origins = append(o.origins, frame)
}
func (o *controlObserver) OnAcceptCHFrame(frame AcceptCHFrame) {
	o.hints = append(o.hints, frame)
}

func (o *controlObserver) OnAcceptCHFrameReceivedViaAlps(frame AcceptCHFrame) {
	o.alpsHints = append(o.alpsHints, frame)
}

func requireSessionError(t *testing.T, s *SpdySession, code ErrorCode, detail string) {
	t.Helper()
	if s.Err == nil || s.Err.Code != code || s.Err.Detail != detail {
		t.Fatalf("session error %#v, want %d %q", s.Err, code, detail)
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
		SerializeAcceptCHFrame(accept), SerializeMetadataFrameHeader(0), unhex("210165"),
		SerializePriorityUpdateFrame(PriorityUpdateFrame{0, "u=1, i"}),
		SerializeGoAwayFrame(GoAwayFrame{12}), SerializeGoAwayFrame(GoAwayFrame{12}),
		SerializeGoAwayFrame(GoAwayFrame{4}),
	}, nil)
	// ORIGIN yields out of HttpDecoder first. ReceiveControlStream must
	// continue decoding the tail of the very same readable region.
	for _, fragment := range []int{1, 9, len(wire)} {
		s := newTestSpdySession(1 << 18)
		var o controlObserver
		s.ControlStreamVisitor = &o
		var input controlInput
		stream := s.ProcessReadUnidirectionalPendingStream(ControlStream, &input)
		for in := wire; len(in) != 0; {
			n := fragment
			if n > len(in) {
				n = len(in)
			}
			input.deliver(stream, in[:n])
			in = in[n:]
		}
		if s.Err != nil || !s.SettingsReceived || !s.GoAwayReceived || s.LastReceivedGoAwayID != 4 ||
			!s.AllowExtendedConnect || s.HTTPDatagramSupport != DatagramRFC || s.MaxOutboundHeaderListSize != 65535 ||
			s.Encoder.MaximumBlockedStreams() != 16 || s.Encoder.MaximumDynamicTableCapacity() != 4096 {
			t.Fatalf("fragment %d state %+v", fragment, s)
		}
		if !bytes.Equal(o.state, settings) || !reflect.DeepEqual(o.goaways, []uint64{12, 12, 4}) ||
			!reflect.DeepEqual(o.origins, []OriginFrame{origin, origin}) || !reflect.DeepEqual(o.hints, []AcceptCHFrame{accept}) {
			t.Fatalf("fragment %d callbacks %#v", fragment, o)
		}
		// GOAWAY(8) closes the session. GOAWAY(0) must not trigger a retry.
		input.deliver(stream, append(SerializeGoAwayFrame(GoAwayFrame{8}), SerializeGoAwayFrame(GoAwayFrame{0})...))
		requireSessionError(t, s, HTTPGoAwayIDLargerThanPrevious, "GOAWAY received with ID 8 greater than previously received ID 4")
		if len(input.region) != 0 || len(o.goaways) != 3 {
			t.Fatalf("remaining bytes %x, GOAWAY callbacks %v", input.region, o.goaways)
		}
	}
}

func TestH3QpackUnblockAfterConnectionClose(t *testing.T) {
	for _, tc := range []struct {
		name, instructions string
		code               ErrorCode
		detail             string
	}{
		{"encoder", "ff2400", ErrorCode(qpack.EncoderStreamInvalidStaticEntry), "Encoder stream error: Invalid static table entry."},
		{"other request", "", QpackDecompressionFailed, "Error decoding headers on stream 0: Invalid relative index."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestSpdySession(1 << 18)
			var first, second headerObserver
			// Both requests wait for the first insert. The first request
			// uses an invalid index. The second would deliver :status 103.
			first.newStream(s, 0)
			second.newStream(s, 4)
			first.deliver(unhex("0103020081"))
			second.deliver(unhex("0103020080"))
			if !first.stream.BlockedOnDecodingHeaders() || !second.stream.BlockedOnDecodingHeaders() {
				t.Fatal("both requests must be blocked before the insert")
			}
			var in controlInput
			stream := s.ProcessReadUnidirectionalPendingStream(QpackEncoderStream, &in)
			// Set capacity, optionally reference a missing name, then insert.
			in.deliver(stream, unhex("3fe101"+tc.instructions+"d903313033"))
			requireSessionError(t, s, tc.code, tc.detail)
			if len(in.region) != 0 || second.block != nil || second.unblocked != 0 {
				t.Fatalf("remaining bytes %x, late headers %v, resumes %d", in.region, second.block, second.unblocked)
			}
			first.stream.OnClose()
			second.stream.OnClose()
			s.Close()
		})
	}
}

func TestH3ControlStreamErrors(t *testing.T) {
	for _, tt := range []struct {
		wire   string
		code   ErrorCode
		detail string
	}{
		{"0000", HTTPFrameUnexpectedOnControlStream, "Invalid frame type 0 received on control stream."},
		{"04000100", HTTPFrameUnexpectedOnControlStream, "Invalid frame type 1 received on control stream."},
		{"04000d0100", HTTPFrameUnexpectedOnControlStream, "Invalid frame type 13 received on control stream."},
		{"2100", HTTPMissingSettingsFrame, "First frame received on control stream is type 33, but it must be SETTINGS."},
		{"04000400", HTTPInvalidFrameSequenceOnControlStream, "SETTINGS frame can only be received once."},
		{"040207", NoError, ""},
		// The original ValidateFrameType narrows unknown frame types to int.
		{"c00000010000000000", HTTPFrameUnexpectedOnControlStream, "Invalid frame type 0 received on control stream."},
		{"0400c00000010000000100", HTTPFrameUnexpectedOnControlStream, "Invalid frame type 1 received on control stream."},
		{"c00000010000000400", NoError, ""},
		{"0400c00000010000000400", HTTPInvalidFrameSequenceOnControlStream, "SETTINGS frame can only be received once."},
		{"c0000001ffffffff00", HTTPMissingSettingsFrame, "First frame received on control stream is type -1, but it must be SETTINGS."},
		{"04020403", HTTPReceiveSpdySetting, "received HTTP/2 specific setting in HTTP/3 session: 4"},
		{"04023302", HTTPInvalidSettingValue, "Received SETTINGS_H3_DATAGRAM with invalid value 2"},
		{"04020802", HTTPInvalidSettingValue, "Received SETTINGS_ENABLE_CONNECT_PROTOCOL with invalid value 2"},
		{"0400070102", HTTPGoAwayInvalidStreamID, "GOAWAY with invalid stream ID"},
		{"0400800f070002002c", InvalidPriorityUpdate, "Invalid PRIORITY_UPDATE frame payload."},
	} {
		t.Run(tt.wire, func(t *testing.T) {
			s := newTestSpdySession(1 << 18)
			var input controlInput
			st := s.ProcessReadUnidirectionalPendingStream(ControlStream, &input)
			input.deliver(st, unhex(tt.wire))
			if tt.code == NoError {
				if s.Err != nil || s.SettingsReceived {
					t.Fatalf("unexpected session state %+v", s)
				}
				return
			}
			requireSessionError(t, s, tt.code, tt.detail)
			input.deliver(st, unhex("0400"))
			requireSessionError(t, s, tt.code, tt.detail)
		})
	}
}

func TestH3UnidirectionalStreamType(t *testing.T) {
	s := newTestSpdySession(1 << 18)
	for _, typ := range []uint64{4, 0x21, WebTransportUnidirectionalStream, 1 << 61} {
		if s.ProcessReadUnidirectionalPendingStream(typ, &controlInput{}) != nil || s.Err != nil {
			t.Fatalf("unrecognized type %d closed session %v", typ, s.Err)
		}
	}
	if s.ProcessReadUnidirectionalPendingStream(ServerPushStream, &controlInput{}) != nil {
		t.Fatal("accepted push")
	}
	requireSessionError(t, s, HTTPReceiveServerPush, "Received server push stream")
	for typ, name := range map[uint64]string{ControlStream: "Control", QpackEncoderStream: "QPACK encoder", QpackDecoderStream: "QPACK decoder"} {
		s := newTestSpdySession(1 << 18)
		if s.ProcessReadUnidirectionalPendingStream(typ, &controlInput{}) == nil || s.ProcessReadUnidirectionalPendingStream(typ, &controlInput{}) != nil {
			t.Fatal(name)
		}
		requireSessionError(t, s, HTTPDuplicateUnidirectionalStream, name+" stream is received twice.")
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
					if !s.ResumeApplicationState(SerializeSettingsFrame(SettingsFrame{tt.id: 32})) || s.Err != nil || s.SettingsReceived {
						t.Fatalf("resume %+v", s)
					}
					s.WasZeroRTTRejected = rejected
					ok := s.OnSettingsFrame(newSettings)
					if newSettings[tt.id] == 32 || rejected && len(newSettings) == 0 {
						if !ok || s.Err != nil || !s.SettingsReceived {
							t.Fatalf("settings %+v", s)
						}
						continue
					}
					if ok || s.SettingsReceived {
						t.Fatalf("accepted %v", newSettings)
					}
					switch {
					case rejected:
						requireSessionError(t, s, HTTPZeroRTTRejectionSettingsMismatch, "Server rejected 0-RTT, aborting because "+tt.change)
					case len(newSettings) == 0:
						requireSessionError(t, s, HTTPZeroRTTResumptionSettingsMismatch, "Server accepted 0-RTT but omitted non-default "+tt.name)
					default:
						requireSessionError(t, s, HTTPZeroRTTResumptionSettingsMismatch, tt.change)
					}
				}
			}
		})
	}
	s := newTestSpdySession(1 << 18)
	if s.ResumeApplicationState(unhex("040201")) {
		t.Fatal("resumed truncated SETTINGS")
	}
}

func TestH3ResumedSettingsIncrease(t *testing.T) {
	// A nonzero QPACK table maximum fixes the modulus used to encode the
	// Required Insert Count. It cannot increase, even after 0-RTT rejection.
	for _, rejected := range []bool{false, true} {
		for _, remembered := range []uint64{0, 32} {
			for _, id := range []uint64{SettingsQpackMaxTableCapacity, SettingsQpackBlockedStreams, SettingsMaxFieldSectionSize} {
				s := newTestSpdySession(1 << 18)
				var observer controlObserver
				s.ControlStreamVisitor = &observer
				if !s.ResumeApplicationState(SerializeSettingsFrame(SettingsFrame{id: remembered})) || s.Err != nil {
					t.Fatal("could not restore SETTINGS")
				}
				s.WasZeroRTTRejected = rejected
				settings := SettingsFrame{id: 33}
				ok := s.OnSettingsFrame(settings)
				if id == SettingsQpackMaxTableCapacity && remembered != 0 {
					if ok || s.SettingsReceived || observer.state != nil || s.Encoder.MaximumDynamicTableCapacity() != remembered {
						t.Fatal("accepted a changed QPACK maximum")
					}
					detail := "Server sent an SETTINGS_QPACK_MAX_TABLE_CAPACITY: 33 while current value is: 32"
					if rejected {
						requireSessionError(t, s, HTTPZeroRTTRejectionSettingsMismatch, "Server rejected 0-RTT, aborting because "+detail)
					} else {
						requireSessionError(t, s, HTTPZeroRTTResumptionSettingsMismatch, detail)
					}
					continue
				}
				if !ok || s.Err != nil || !s.SettingsReceived || !bytes.Equal(observer.state, SerializeSettingsFrame(settings)) {
					t.Fatalf("setting %#x from %d to 33: %v", id, remembered, s.Err)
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
		if got := s.OnAlpsData(unhex(tt.wire)); got != tt.detail {
			t.Fatalf("%s got %q, want %q", tt.wire, got, tt.detail)
		}
	}
	s := newTestSpdySession(1 << 18)
	frame := AcceptCHFrame{[]AcceptCHPair{{"https://a.example", "sec-ch-ua"}, {"https://b.example", "sec-ch-ua-platform"}}}
	settings := SettingsFrame{SettingsQpackMaxTableCapacity: 4096, SettingsMaxFieldSectionSize: 512}
	o := controlObserver{}
	wire := bytes.Join([][]byte{unhex("2102aabb"), SerializeSettingsFrame(settings), SerializeAcceptCHFrame(frame)}, nil)
	s.ControlStreamVisitor = &o
	if err := s.OnAlpsData(wire); err != "" || s.SettingsReceived || s.MaxOutboundHeaderListSize != 512 ||
		len(o.hints) != 0 || !reflect.DeepEqual(o.alpsHints, []AcceptCHFrame{frame}) {
		t.Fatalf("ALPS %q %+v %#v", err, s, o.alpsHints)
	}
	if !s.OnSettingsFrame(settings) || !s.SettingsReceived {
		t.Fatalf("SETTINGS after ALPS %v", s.Err)
	}
}

func TestH3SettingsForUnnegotiatedProtocols(t *testing.T) {
	for _, id := range []uint64{SettingsH3DatagramDraft04, SettingsWebTransDraft00, SettingsWebTransMaxSessionsDraft07} {
		for _, value := range []uint64{0, 1, 2, 1<<62 - 1} {
			s := newTestSpdySession(1 << 18)
			if !s.OnSettingsFrame(SettingsFrame{id: value}) || s.Err != nil || !s.SettingsReceived ||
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
	if !s.OnSettingsFrame(SettingsFrame{SettingsH3Datagram: 0, SettingsH3DatagramDraft04: 2}) || s.HTTPDatagramSupport != DatagramRFC || s.Err != nil {
		t.Fatalf("final state %+v", s)
	}
}
