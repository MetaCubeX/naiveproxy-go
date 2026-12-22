package core

import (
	"bytes"
	"math/rand"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/testutil/reference"
)

func testFrameHeader(length uint64, kind FrameType) []byte {
	writer := common.NewDataWriter(make([]byte, 16))
	if !writeFrameHeader(length, kind, &writer) {
		return nil
	}
	return writer.Data()
}

type trace struct {
	*reference.Buffer
	pause int
}

func (t *trace) next() bool {
	if t.pause == 0 {
		return true
	}
	t.pause--
	return t.pause != 0
}
func (t *trace) OnError(d *HTTPDecoder) {
	t.U8(1)
	t.U32(uint32(d.ErrorCode()))
	t.StringField(d.ErrorDetail())
}
func (t *trace) OnMaxPushIDFrame() bool {
	t.U8(2)
	return t.next()
}
func (t *trace) OnGoAwayFrame(g GoAwayFrame) bool {
	t.U8(3)
	t.U64(g.ID)
	return t.next()
}
func (t *trace) OnSettingsFrameStart(h uint64) bool {
	t.U8(4)
	t.U64(h)
	return t.next()
}
func (t *trace) OnSettingsFrame(s SettingsFrame) bool {
	t.U8(5)
	t.Data(SerializeSettingsFrame(s))
	return t.next()
}
func (t *trace) OnDataFrameStart(h uint64, n uint64) bool {
	t.U8(6)
	t.U64(h)
	t.U64(n)
	return t.next()
}
func (t *trace) OnDataFramePayload(p []byte) bool {
	t.U8(7)
	t.Data(p)
	return t.next()
}
func (t *trace) OnDataFrameEnd() bool {
	t.U8(8)
	return t.next()
}
func (t *trace) OnHeadersFrameStart(h uint64, n uint64) bool {
	t.U8(9)
	t.U64(h)
	t.U64(n)
	return t.next()
}
func (t *trace) OnHeadersFramePayload(p []byte) bool {
	t.U8(10)
	t.Data(p)
	return t.next()
}
func (t *trace) OnHeadersFrameEnd() bool {
	t.U8(11)
	return t.next()
}
func (t *trace) OnPriorityUpdateFrameStart(h uint64) bool {
	t.U8(12)
	t.U64(h)
	return t.next()
}
func (t *trace) OnPriorityUpdateFrame(u PriorityUpdateFrame) bool {
	t.U8(13)
	t.U64(u.PrioritizedElementID)
	t.StringField(u.PriorityFieldValue)
	return t.next()
}
func (t *trace) OnOriginFrameStart(h uint64) bool {
	t.U8(14)
	t.U64(h)
	return t.next()
}
func (t *trace) OnOriginFrame(o OriginFrame) bool {
	t.U8(15)
	t.Data(SerializeOriginFrame(o))
	return t.next()
}
func (t *trace) OnAcceptCHFrameStart(h uint64) bool {
	t.U8(16)
	t.U64(h)
	return t.next()
}
func (t *trace) OnAcceptCHFrame(a AcceptCHFrame) bool {
	t.U8(17)
	t.Data(SerializeAcceptCHFrame(a))
	return t.next()
}
func (t *trace) OnWebTransportStreamFrameType(h uint64, id uint64) {
	t.U8(18)
	t.U64(h)
	t.U64(id)
}
func (t *trace) OnMetadataFrameStart(h uint64, n uint64) bool {
	t.U8(19)
	t.U64(h)
	t.U64(n)
	return t.next()
}
func (t *trace) OnMetadataFramePayload(p []byte) bool {
	t.U8(20)
	t.Data(p)
	return t.next()
}
func (t *trace) OnMetadataFrameEnd() bool {
	t.U8(21)
	return t.next()
}
func (t *trace) OnUnknownFrameStart(typ FrameType, h uint64, n uint64) bool {
	t.U8(22)
	t.U64(uint64(typ))
	t.U64(h)
	t.U64(n)
	return t.next()
}
func (t *trace) OnUnknownFramePayload(p []byte) bool {
	t.U8(23)
	t.Data(p)
	return t.next()
}
func (t *trace) OnUnknownFrameEnd() bool {
	t.U8(24)
	return t.next()
}

func TestHTTP3Reference(t *testing.T) {
	var c reference.Comparison
	random := rand.New(rand.NewSource(821909))
	check := func(pause int, web bool, parts ...[]byte) {
		c.Op('D')
		c.Input.U32(uint32(pause))
		c.Input.Bool(web)
		c.Input.U32(uint32(len(parts)))
		d := NewHTTPDecoder(&trace{&c.Output, pause})
		if web {
			d.EnableWebTransportStreamParsing()
		}
		var pending []byte
		for _, b := range parts {
			c.Input.Data(b)
			if d.ErrorCode() != qNoError {
				continue
			}
			pending = append(pending, b...)
			n := d.ProcessInput(pending)
			c.Output.U8(0)
			c.Output.U32(uint32(n))
			c.Output.Bool(d.AtFrameBoundary())
			pending = pending[n:]
		}
		c.Output.U32(uint32(len(d.DecodedFrameTypes())))
		for _, kind := range d.DecodedFrameTypes() {
			c.Output.U64(uint64(kind))
		}
		settings := SettingsFrame{}
		c.Output.Bool(DecodeSettings(bytes.Join(parts, nil), settings))
		c.Output.Data(SerializeSettingsFrame(settings))
	}
	for _, v := range []uint64{0, 1, 62, 63, 64, 65, 127, 255, 1024, 16383, 16384, 1<<30 - 1, 1 << 30, 1<<32 - 1, 1 << 32, 1<<62 - 1} {
		text := "u=7, i"
		c.Op('E')
		c.Input.U64(v)
		c.Input.StringField(text)
		c.Output.Data(SerializeHeadersFrameHeader(v))
		c.Output.Data(SerializeMetadataFrameHeader(v))
		c.Output.Data(SerializeWebTransportStreamFrameHeader(v))
		c.Output.Data(SerializeGoAwayFrame(GoAwayFrame{v}))
		c.Output.Data(SerializePriorityUpdateFrame(PriorityUpdateFrame{v, text}))
		c.Output.Data(SerializeDataFrameHeader(v))
		for _, kind := range []FrameType{Data, Headers, Settings, GoAway, Origin, MaxPushID, PriorityUpdateRequestStream, AcceptCH, Metadata, WebTransportStream, FrameType(1 << 60)} {
			b := testFrameHeader(v, kind)
			for split := 0; split <= len(b); split++ {
				check(0, false, b[:split], b[split:])
				if kind == WebTransportStream {
					check(0, true, b[:split], b[split:], []byte{1})
				}
			}
		}
	}
	for _, kind := range []FrameType{Data, Headers, 2, 3, Settings, 5, 6, GoAway, 8, 9, Origin, MaxPushID, PriorityUpdateRequestStream, AcceptCH, Metadata, WebTransportStream, FrameType(1 << 40)} {
		for n := 0; n <= 18; n++ {
			payload := make([]byte, n)
			random.Read(payload)
			b := append(testFrameHeader(uint64(n), kind), payload...)
			for split := 0; split <= len(b); split++ {
				check(0, false, b[:split], b[split:])
			}
		}
	}
	for _, b := range [][]byte{{4, 4, 1, 2, 1, 3}, {4, 2, 1, 64}, {4, 1, 64}, {4, 0, 0, 0}, {0x40, 4, 0x80, 0, 0, 0}, {0x40, 0x89, 3, 2, 'a', 'b'}} {
		check(0, false, b)
	}
	for i := 0; i < 2000; i++ {
		v := uint64(random.Int63n(1 << 62))
		noise := make([]byte, random.Intn(40))
		random.Read(noise)
		c.Op('E')
		c.Input.U64(v)
		c.Input.Data(noise)
		c.Output.Data(SerializeHeadersFrameHeader(v))
		c.Output.Data(SerializeMetadataFrameHeader(v))
		c.Output.Data(SerializeWebTransportStreamFrameHeader(v))
		c.Output.Data(SerializeGoAwayFrame(GoAwayFrame{v}))
		c.Output.Data(SerializePriorityUpdateFrame(PriorityUpdateFrame{v, string(noise)}))
		c.Output.Data(SerializeDataFrameHeader(v))
		greased, _ := SerializeGreasingFrame(NewQuicheRandom(random))
		stream := bytes.Join([][]byte{
			SerializeSettingsFrame(SettingsFrame{0x1: v, 0x6: 65536, 0x33: 1}), greased,
			SerializeDataFrameHeader(uint64(len(noise))), noise,
			SerializeHeadersFrameHeader(0), SerializeOriginFrame(OriginFrame{[]string{string(noise), "https://example.org"}}),
			SerializeAcceptCHFrame(AcceptCHFrame{[]AcceptCHPair{{"a", "b"}, {string(noise), "d"}}}),
			SerializePriorityUpdateFrame(PriorityUpdateFrame{v, "i"}), SerializeMetadataFrameHeader(0),
			SerializeGoAwayFrame(GoAwayFrame{v}), {byte(MaxPushID), 1, 1}, greased, noise,
		}, nil)
		var parts [][]byte
		for len(stream) > 0 {
			n := random.Intn(25) + 1
			if n > len(stream) {
				n = len(stream)
			}
			parts = append(parts, stream[:n])
			stream = stream[n:]
		}
		check(random.Intn(25), false, append(parts, nil)...)
	}
	c.Check(t, "QUICHE_HTTP3_REFERENCE", "a243a74a79cd90f6b889cb7ec21f304c9ed784c1d73ff03ca7327cdff31fcb4c")
}

type payloadProgress struct {
	trace
	decoder             *HTTPDecoder
	headerLength        uint64
	remainingAtCallback uint64
}

func (v *payloadProgress) OnDataFrameStart(headerLength, _ uint64) bool {
	v.headerLength = headerLength
	return true
}
func (v *payloadProgress) OnUnknownFrameStart(_ FrameType, headerLength, _ uint64) bool {
	v.headerLength = headerLength
	return true
}
func (v *payloadProgress) OnDataFramePayload([]byte) bool {
	v.remainingAtCallback = v.decoder.remainingFrameLength
	return false
}
func (v *payloadProgress) OnUnknownFramePayload([]byte) bool {
	v.remainingAtCallback = v.decoder.remainingFrameLength
	return false
}

func TestDecoderPayloadAccountingAndResume(t *testing.T) {
	for _, tc := range []struct {
		frameType FrameType
		remaining uint64
	}{{Data, 2}, {0x20, 1}} {
		v := &payloadProgress{trace: trace{Buffer: new(reference.Buffer)}}
		d := NewHTTPDecoder(v)
		v.decoder = d
		// Both fields are deliberately longer than their minimal encoding.
		wire := []byte{0x40, byte(tc.frameType), 0x80, 0, 0, 2, 'a', 'b'}
		for i, b := range wire {
			if n := d.ProcessInput([]byte{b}); n != 1 || d.ErrorCode() != qNoError {
				t.Fatalf("type %#x byte %d consumed %d, error %v", tc.frameType, i, n, d.ErrorDetail())
			}
			if i == 6 && (v.headerLength != 6 || v.remainingAtCallback != tc.remaining || d.remainingFrameLength != 1) {
				t.Fatalf("type %#x header %d, remaining %d during and %d after callback",
					tc.frameType, v.headerLength, v.remainingAtCallback, d.remainingFrameLength)
			}
		}
		if d.state != finishParsing || d.ProcessInput(nil) != 0 || !d.AtFrameBoundary() {
			t.Fatal("end callback was not resumed")
		}
		endType := byte(8) // OnDataFrameEnd
		if tc.frameType != Data {
			endType = 24 // OnUnknownFrameEnd
		}
		if !bytes.Equal(v.Bytes(), []byte{endType}) {
			t.Fatalf("unexpected callback trace %v", v.Bytes())
		}
	}
}

func TestEncoderRejectsInvalidLengths(t *testing.T) {
	const overflow = 1 << 62
	if SerializeDataFrameHeader(overflow) != nil ||
		SerializeHeadersFrameHeader(overflow) != nil ||
		SerializeSettingsFrame(SettingsFrame{1: overflow}) != nil ||
		SerializeSettingsFrame(SettingsFrame{overflow: 1}) != nil ||
		SerializeGoAwayFrame(GoAwayFrame{overflow}) != nil ||
		SerializePriorityUpdateFrame(PriorityUpdateFrame{overflow, "u=1"}) != nil ||
		SerializeWebTransportStreamFrameHeader(overflow) != nil ||
		SerializeMetadataFrameHeader(overflow) != nil ||
		SerializeOriginFrame(OriginFrame{[]string{string(make([]byte, 65536))}}) != nil {
		t.Fatal("encoder accepted an unrepresentable field")
	}
}

func TestDecoderRejectsPushBeforeLength(t *testing.T) {
	for _, kind := range []FrameType{CancelPush, PushPromise} {
		d := NewHTTPDecoder(&trace{Buffer: new(reference.Buffer)})
		// A split, non-minimal type must be rejected before the length byte.
		if n := d.ProcessInput([]byte{0x40}); n != 1 || d.ErrorCode() != qNoError {
			t.Fatalf("prefix %d: %d %s", kind, n, d.ErrorDetail())
		}
		if n := d.ProcessInput([]byte{byte(kind), 1, 0}); n != 1 || d.ErrorCode() != qHTTPFrameError {
			t.Fatalf("type %d: %d %s", kind, n, d.ErrorDetail())
		}
	}
}

func TestDecoderOriginAsUnknownFrame(t *testing.T) {
	for _, size := range []byte{0, 1} {
		v := &trace{Buffer: new(reference.Buffer)}
		d := NewHTTPDecoder(v)
		d.enableOriginFrame = false
		wire := []byte{byte(Origin), size, 0}[:2+size]
		if n := d.ProcessInput(wire); n != len(wire) || !d.AtFrameBoundary() || d.ErrorCode() != qNoError {
			t.Fatalf("size %d: %d %s", size, n, d.ErrorDetail())
		}
		want := &trace{Buffer: new(reference.Buffer)}
		want.OnUnknownFrameStart(Origin, 2, uint64(size))
		if size != 0 {
			want.OnUnknownFramePayload([]byte{0})
		}
		want.OnUnknownFrameEnd()
		if !bytes.Equal(v.Bytes(), want.Bytes()) {
			t.Fatalf("size %d: got %x, want %x", size, v.Bytes(), want.Bytes())
		}
	}
}
