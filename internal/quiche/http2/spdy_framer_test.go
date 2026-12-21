package http2

import (
	"math/rand"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/hpack"
	"github.com/metacubex/naiveproxy-go/internal/quiche/internal/reference"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

type trace struct {
	*reference.Buffer
	accept bool
}

func (t *trace) OnError(err SpdyFramerError, detail string) {
	t.U8(1)
	t.U32(uint32(err))
	t.StringField(detail)
}
func (t *trace) OnCommonHeader(id uint32, n int, kind decoder.FrameType, flags byte) {
	t.U8(2)
	t.U32(uint32(id))
	t.U32(uint32(n))
	t.U32(uint32(kind))
	t.U32(uint32(flags))
}
func (t *trace) OnDataFrameHeader(id uint32, n int, fin bool) {
	t.U8(3)
	t.U32(uint32(id))
	t.U32(uint32(n))
	t.Bool(fin)
}
func (t *trace) OnStreamFrameData(id uint32, data []byte) {
	t.U8(4)
	t.U32(uint32(id))
	t.Data(data)
}
func (t *trace) OnStreamEnd(id uint32) {
	t.U8(5)
	t.U32(uint32(id))
}
func (t *trace) OnStreamPadLength(id uint32, n int) {
	t.U8(6)
	t.U32(uint32(id))
	t.U32(uint32(n))
}
func (t *trace) OnStreamPadding(id uint32, n int) {
	t.U8(7)
	t.U32(uint32(id))
	t.U32(uint32(n))
}
func (t *trace) OnHeaderFrameStart(id uint32) hpack.HeadersHandler {
	t.U8(8)
	t.U32(uint32(id))
	return t
}
func (t *trace) OnHeaderFrameEnd(id uint32) {
	t.U8(9)
	t.U32(uint32(id))
}
func (t *trace) OnRstStream(id uint32, code decoder.ErrorCode) {
	t.U8(10)
	t.U32(uint32(id))
	t.U32(uint32(code))
}
func (t *trace) OnSettings() {
	t.U8(11)
}
func (t *trace) OnSetting(sid decoder.SettingsParameter, value uint32) {
	t.U8(12)
	t.U32(uint32(sid))
	t.U32(uint32(value))
}
func (t *trace) OnSettingsAck() {
	t.U8(13)
}
func (t *trace) OnSettingsEnd() {
	t.U8(14)
}
func (t *trace) OnPing(ping uint64, ack bool) {
	t.U8(15)
	t.U64(ping)
	t.Bool(ack)
}
func (t *trace) OnGoAway(id uint32, code decoder.ErrorCode) {
	t.U8(16)
	t.U32(uint32(id))
	t.U32(uint32(code))
}
func (t *trace) OnHeaders(id uint32, n int, pri bool, weight int, parent uint32, exc bool, fin bool, end bool) {
	t.U8(17)
	t.U32(uint32(id))
	t.U32(uint32(n))
	t.Bool(pri)
	t.U32(uint32(weight))
	t.U32(uint32(parent))
	t.Bool(exc)
	t.Bool(fin)
	t.Bool(end)
}
func (t *trace) OnWindowUpdate(id uint32, delta int) {
	t.U8(18)
	t.U32(uint32(id))
	t.U32(uint32(delta))
}
func (t *trace) OnGoAwayFrameData(data []byte) bool {
	t.U8(19)
	t.Data(data)
	return t.accept
}
func (t *trace) OnPushPromise(id uint32, pid uint32, end bool) {
	t.U8(20)
	t.U32(uint32(id))
	t.U32(uint32(pid))
	t.Bool(end)
}
func (t *trace) OnContinuation(id uint32, n int, end bool) {
	t.U8(21)
	t.U32(uint32(id))
	t.U32(uint32(n))
	t.Bool(end)
}
func (t *trace) OnAltSvc(id uint32, origin string, services []AlternativeService) {
	t.U8(22)
	t.U32(uint32(id))
	t.StringField(origin)
	t.U32(uint32(len(services)))
	for _, s := range services {
		t.StringField(s.ProtocolID)
		t.StringField(s.Host)
		t.U32(uint32(s.Port))
		t.U32(s.MaxAgeSeconds)
		t.U32(uint32(len(s.Version)))
		for _, v := range s.Version {
			t.U32(v)
		}
	}
}
func (t *trace) OnPriority(id uint32, parent uint32, weight int, exc bool) {
	t.U8(23)
	t.U32(uint32(id))
	t.U32(uint32(parent))
	t.U32(uint32(weight))
	t.Bool(exc)
}
func (t *trace) OnPriorityUpdate(id uint32, text string) {
	t.U8(24)
	t.U32(uint32(id))
	t.StringField(text)
}
func (t *trace) OnUnknownFrame(id uint32, kind decoder.FrameType) bool {
	t.U8(25)
	t.U32(uint32(id))
	t.U32(uint32(kind))
	return t.accept
}
func (t *trace) OnUnknownFrameStart(id uint32, n int, kind decoder.FrameType, flags byte) {
	t.U8(26)
	t.U32(uint32(id))
	t.U32(uint32(n))
	t.U32(uint32(kind))
	t.U32(uint32(flags))
}
func (t *trace) OnUnknownFramePayload(id uint32, payload []byte) {
	t.U8(27)
	t.U32(uint32(id))
	t.Data(payload)
}
func (t *trace) OnHeaderBlockStart() {
	t.U8(28)
}
func (t *trace) OnHeader(name string, field string) {
	t.U8(29)
	t.StringField(name)
	t.StringField(field)
}
func (t *trace) OnHeaderBlockEnd(uncompressed uint64, compressed uint64) {
	t.U8(30)
	t.U64(uncompressed)
	t.U64(compressed)
}

func TestFrameAdapter(t *testing.T) {
	var c reference.Comparison
	prng := rand.New(rand.NewSource(246093))
	compare := func(accept bool, max int, parts ...[]byte) {
		c.Op('D')
		c.Input.Bool(accept)
		c.Input.U32(uint32(max))
		c.Input.U32(uint32(len(parts)))
		d := NewDecoderAdapter()
		d.SetVisitor(&trace{&c.Output, accept})
		d.SetMaxFrameSize(max)
		for _, part := range parts {
			c.Input.Data(part)
			n := d.ProcessInput(part)
			c.Output.U8(0)
			c.Output.U32(uint32(n))
			c.Output.U32(uint32(d.State()))
			c.Output.U32(uint32(d.SpdyFramerError()))
			c.Output.Bool(d.ProbableHTTPResponse())
		}
	}
	max := decoder.DefaultMaxFrameSize
	var f Framer
	for _, kind := range []decoder.FrameType{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 255} {
		for _, flags := range []byte{0, 1, 4, 8, 0x20, 0x28, 0xff} {
			for n := 0; n <= 14; n++ {
				data := make([]byte, n)
				prng.Read(data)
				if n > 0 && flags&decoder.FlagPadded != 0 && n%4 != 0 {
					data[0] = byte(n % 3)
				}
				for _, id := range []uint32{0, 1} {
					frame := f.SerializeUnknown(NewUnknownIR(id, kind, flags, data))
					compare(true, max, frame)
					for _, i := range []int{5, 9, 9 + n/2, len(frame)} {
						compare(true, max, frame[:i], frame[i:])
					}
					compare(false, 5, frame[:9], frame[9:])
				}
			}
		}
	}
	for _, v := range []string{"clear", "", "h2=\":443\"", "hq=\":433\"; quic=1;quic=facd", "hq=\":433\";quic=0", "foo=\"[::1]:443\"; ma=442; v=\"8,9,211\"", "%3fh2=\"a\\\"b:43\" , h3=\"c\\\\d:456\" ; persist=1", "h3=\":80\";ma=0", "h2=\":65536\"", "h3=\":80\";ma=4294967296", "h3=\":8080\"; v=\"1,\""} {
		for i := 0; i < 100; i++ {
			b := []byte(v)
			if len(b) > 0 && i > 0 {
				b[prng.Intn(len(b))] = byte(prng.Intn(127))
			}
			frame := f.SerializeUnknown(NewUnknownIR(0, decoder.AltSvc, 0, append([]byte{0, 2, 'o', 'k'}, b...)))
			compare(true, max, frame)
		}
	}
	for i := 0; i < 2000; i++ {
		data := make([]byte, prng.Intn(14))
		prng.Read(data)
		if i%2 == 0 {
			data = []byte{0x88, 0x40, 1, 'a', 1, 'b', 0xbe}
		}
		split := prng.Intn(len(data) + 1)
		frame := f.SerializeUnknown(NewUnknownIR(1, decoder.Headers, 1, data[:split]))
		id := uint32(1)
		if i%5 == 0 {
			id = 3
		}
		frame = append(frame, f.SerializeUnknown(NewUnknownIR(id, decoder.Continuation, 4, data[split:]))...)
		trailer := NewDataIR(1, []byte("x"))
		trailer.Fin = true
		trailer.SetPaddingLen(1)
		frame = append(frame, f.SerializeData(trailer)...)
		cut := prng.Intn(len(frame))
		compare(true, max, frame[:cut], frame[cut:])
	}
	compare(true, max, []byte("HTTP/1.1 400\r\n"))
	compare(true, max, f.SerializeUnknown(NewUnknownIR(1, decoder.Headers, 0, nil)), f.SerializeData(NewDataIR(1, nil)))
	c.Check(t, "QUICHE_FRAMER_REFERENCE", "956c22b3e9552e0e41803ab32dd03ec05536d851738ba42074c42cdeb2cf7dc7")
}

func TestFrameEncoder(t *testing.T) {
	var c reference.Comparison
	prng := rand.New(rand.NewSource(12416))
	var f Framer
	for i := 0; i < 2000; i++ {
		id := uint32(prng.Int31()) | 1
		fin := prng.Intn(2) == 0
		pad := prng.Intn(257)
		if i%3 == 0 {
			pad = 0
		}
		parent := uint32(prng.Int31()) | 1
		weight := prng.Intn(256) + 1
		exc := prng.Intn(2) == 0
		p := &decoder.PriorityFields{StreamDependency: parent, Weight: uint32(weight), IsExclusive: exc}
		code := decoder.ErrorCode(prng.Intn(14))
		ping := prng.Uint64()
		putFields := func() {
			c.Input.U32(id)
			c.Input.Bool(fin)
			c.Input.U32(uint32(pad))
			c.Input.U32(parent)
			c.Input.U32(uint32(weight))
			c.Input.Bool(exc)
		}
		data := make([]byte, prng.Intn(200))
		prng.Read(data)
		c.Op('E')
		putFields()
		c.Input.U8(byte(code))
		c.Input.U64(ping)
		c.Input.Data(data)
		dataIR := NewDataIR(id, data)
		dataIR.Fin = fin
		if pad > 0 {
			dataIR.SetPaddingLen(pad)
		}
		c.Output.Data(f.SerializeData(dataIR))
		c.Output.Data(f.SerializeGoAway(NewGoAwayIR(id, code, string(data))))
		c.Output.Data(f.SerializePriority(NewPriorityIR(id, p.StreamDependency, int(p.Weight), p.IsExclusive)))
		c.Output.Data(f.SerializePriorityUpdate(NewPriorityUpdateIR(0, id, string(data))))
		c.Output.Data(f.SerializeRstStream(NewRstStreamIR(id, code)))
		c.Output.Data(f.SerializeWindowUpdate(NewWindowUpdateIR(id, int32(parent))))
		c.Output.Data(f.SerializePing(&PingIR{ID: ping, IsAck: fin}))
		var settings SettingsMap
		if !fin {
			settings = SettingsMap{EnableConnectProtocol: parent, decoder.InitialWindowSize: id, decoder.HeaderTableSize: uint32(weight)}
		}
		c.Output.Data(f.SerializeSettings(&SettingsIR{Values: settings, IsAck: fin}))
		c.Output.U32(uint32(Spdy3PriorityToHTTP2Weight(uint8(code))))
		c.Output.U32(uint32(HTTP2WeightToSpdy3Priority(weight)))
		if i%10 == 0 {
			c.Op('S')
			size := uint32(prng.Intn(1 << 16))
			c.Input.U32(size)
			f.UpdateHeaderEncoderTableSize(size)
		}
		if i%7 == 0 {
			weight = 0
			p = nil
		}
		if i%59 == 0 {
			data = make([]byte, prng.Intn(70000)+16000)
			prng.Read(data)
		}
		h := common.Headers{
			{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: "example.org:443"},
			{Name: "x-variable", Value: string(data)}, {Name: "x-variable", Value: "test"},
		}
		c.Op('H')
		putFields()
		c.Input.U32(uint32(len(h)))
		for _, line := range h {
			c.Input.StringField(line.Name)
			c.Input.StringField(line.Value)
		}
		headers := NewHeadersIR(id, headerblock.New(h))
		headers.Fin = fin
		if p != nil {
			headers.HasPriority = true
			headers.Weight = int(p.Weight)
			headers.ParentStreamID = p.StreamDependency
			headers.Exclusive = p.IsExclusive
		}
		if pad > 0 {
			headers.SetPaddingLen(pad)
		}
		c.Output.Data(f.SerializeHeaders(headers))
	}
	c.Check(t, "QUICHE_FRAMER_REFERENCE", "6639ca3abcb5dd34abb089219379aafa6ad08b8f9b5d2428cca5fe5061013c06")
}

func TestAltSvcRoundTrip(t *testing.T) {
	for _, v := range []string{"clear", "h2=\":443\"", "hq=\":433\"; quic=1; quic=facd", "foo=\"[::1]:443\"; ma=442; v=\"8,9,211\"", "%3Fh2=\"a\\\"b:43\",h3=\"c\\\\d:456\"", "%CFh2=\":444\""} {
		var got []AlternativeService
		if !ParseAltSvcHeaderFieldValue(v, &got) || SerializeAltSvcHeaderFieldValue(got) != v {
			t.Errorf("round trip %q: %v", v, got)
		}
	}
}
func TestDecoderAdapterStateNumbers(t *testing.T) {
	for i, state := range []SpdyState{
		SPDY_ERROR, SPDY_READY_FOR_FRAME, SPDY_FRAME_COMPLETE, SPDY_READING_COMMON_HEADER, SPDY_CONTROL_FRAME_PAYLOAD,
		SPDY_READ_DATA_FRAME_PADDING_LENGTH, SPDY_CONSUME_PADDING, SPDY_IGNORE_REMAINING_PAYLOAD, SPDY_FORWARD_STREAM_FRAME,
		SPDY_CONTROL_FRAME_BEFORE_HEADER_BLOCK, SPDY_CONTROL_FRAME_HEADER_BLOCK, SPDY_GOAWAY_FRAME_PAYLOAD, SPDY_SETTINGS_FRAME_HEADER,
		SPDY_SETTINGS_FRAME_PAYLOAD, SPDY_ALTSVC_FRAME_PAYLOAD, SPDY_EXTENSION_FRAME_PAYLOAD,
	} {
		if int(state) != i {
			t.Errorf("SpdyState %d = %d", i, state)
		}
	}
}
