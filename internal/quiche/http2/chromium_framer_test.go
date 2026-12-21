package http2_test

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/quiche/internal/reference"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

type bufferedTrace struct {
	*reference.Buffer
	accept bool
}

func (t bufferedTrace) dependency(p decoder.PriorityFields) {
	t.U32(p.StreamDependency)
	t.U32(p.Weight)
	t.Bool(p.IsExclusive)
}

func (t bufferedTrace) block(b *common.HttpHeaderBlock) {
	t.U32(uint32(b.Len()))
	for _, field := range headerblock.Consolidated(b) {
		t.StringField(field.Name)
		t.StringField(field.Value)
	}
}

func (t bufferedTrace) OnError(e http2.SpdyFramerError) { t.U8(1); t.U32(uint32(e)) }
func (t bufferedTrace) OnStreamError(id uint32, detail string) {
	t.U8(2)
	t.U32(id)
	t.StringField(detail)
}
func (t bufferedTrace) OnDataFrameHeader(id uint32, n int, fin bool) {
	t.U8(3)
	t.U32(id)
	t.U32(uint32(n))
	t.Bool(fin)
}
func (t bufferedTrace) OnStreamFrameData(id uint32, data []byte) { t.U8(4); t.U32(id); t.Data(data) }
func (t bufferedTrace) OnStreamEnd(id uint32)                    { t.U8(5); t.U32(id) }
func (t bufferedTrace) OnStreamPadding(id uint32, n int)         { t.U8(6); t.U32(id); t.U32(uint32(n)) }
func (t bufferedTrace) OnRstStream(id uint32, code decoder.ErrorCode) {
	t.U8(7)
	t.U32(id)
	t.U32(uint32(code))
}
func (t bufferedTrace) OnSettings() { t.U8(8) }
func (t bufferedTrace) OnSetting(id decoder.SettingsParameter, v uint32) {
	t.U8(9)
	t.U32(uint32(id))
	t.U32(v)
}
func (t bufferedTrace) OnSettingsAck()             { t.U8(10) }
func (t bufferedTrace) OnSettingsEnd()             { t.U8(11) }
func (t bufferedTrace) OnPing(id uint64, ack bool) { t.U8(12); t.U64(id); t.Bool(ack) }
func (t bufferedTrace) OnGoAway(id uint32, code decoder.ErrorCode, debug string) {
	t.U8(13)
	t.U32(id)
	t.U32(uint32(code))
	t.StringField(debug)
}
func (t bufferedTrace) OnHeaders(id uint32, hasPriority bool, weight int, parentStreamID uint32, exclusive, fin bool, b *common.HttpHeaderBlock, _ time.Time) {
	t.U8(14)
	t.U32(id)
	t.Bool(hasPriority)
	if hasPriority {
		t.dependency(decoder.PriorityFields{StreamDependency: parentStreamID, Weight: uint32(weight), IsExclusive: exclusive})
	}
	t.Bool(fin)
	t.block(b)
}
func (t bufferedTrace) OnWindowUpdate(id uint32, delta int) {
	t.U8(15)
	t.U32(id)
	t.U32(uint32(delta))
}
func (t bufferedTrace) OnPushPromise(id, promised uint32, b *common.HttpHeaderBlock) {
	t.U8(16)
	t.U32(id)
	t.U32(promised)
	t.block(b)
}
func (t bufferedTrace) OnAltSvc(id uint32, origin string, services []http2.AlternativeService) {
	t.U8(17)
	t.U32(id)
	t.StringField(origin)
	t.U32(uint32(len(services)))
}
func (t bufferedTrace) OnUnknownFrame(id uint32, kind decoder.FrameType) bool {
	t.U8(18)
	t.U32(id)
	t.U8(byte(kind))
	return t.accept
}

func TestChromiumBufferedSpdyFramer(t *testing.T) {
	var c reference.Comparison
	prng := rand.New(rand.NewSource(813417))
	compare := func(accept bool, limit, table uint32, parts ...[]byte) {
		c.Op('B')
		c.Input.Bool(accept)
		c.Input.U32(limit)
		c.Input.U32(table)
		c.Input.U32(uint32(len(parts)))
		d := spdy.NewBufferedFramer(limit, time.Now)
		d.SetVisitor(bufferedTrace{&c.Output, accept})
		d.UpdateHeaderDecoderTableSize(table)
		for _, part := range parts {
			c.Input.Data(part)
			n := d.ProcessInput(part)
			c.Output.U8(0)
			c.Output.U32(uint32(n))
			c.Output.U32(uint32(d.State()))
			c.Output.U32(uint32(d.SpdyFramerError()))
			c.Output.Bool(d.HasError())
		}
	}
	var f http2.Framer
	settings := f.SerializeSettings(&http2.SettingsIR{Values: http2.SettingsMap{decoder.HeaderTableSize: 65536, decoder.InitialWindowSize: 1 << 26}})
	priority := decoder.PriorityFields{Weight: 147, StreamDependency: 1, IsExclusive: true}
	fields := headerblock.New(common.Headers{
		{Name: ":status", Value: "200"}, {Name: "set-cookie", Value: "first"}, {Name: "cookie", Value: "one"},
		{Name: "set-cookie", Value: "second"}, {Name: "cookie", Value: "two"},
	})
	headers := http2.NewHeadersIR(3, fields)
	headers.HasPriority = true
	headers.Weight = int(priority.Weight)
	headers.ParentStreamID = priority.StreamDependency
	headers.Exclusive = priority.IsExclusive
	headers.SetPaddingLen(8)
	response := f.SerializeHeaders(headers)
	headers = http2.NewHeadersIR(5, fields)
	headers.Fin = true
	repeat := f.SerializeHeaders(headers)
	alt := f.SerializeUnknown(http2.NewUnknownIR(0, decoder.AltSvc, 0, []byte("\x00\x02okh2=\":443\"")))
	push := f.SerializeUnknown(http2.NewUnknownIR(1, decoder.PushPromise, 4, []byte{0, 0, 0, 2, 0x82, 0x87, 0x84}))
	badName := f.SerializeUnknown(http2.NewUnknownIR(1, decoder.Headers, 4, []byte{0x88, 0x40, 1, 'X', 1, 'v'}))
	dataIR := http2.NewDataIR(3, []byte("abc"))
	dataIR.Fin = true
	dataIR.SetPaddingLen(8)
	all := bytes.Join([][]byte{
		settings, f.SerializeSettings(&http2.SettingsIR{IsAck: true}), f.SerializePing(&http2.PingIR{ID: 17179869184, IsAck: true}),
		response, f.SerializeData(dataIR), repeat, push, badName,
		f.SerializeRstStream(http2.NewRstStreamIR(3, decoder.Cancel)), f.SerializeWindowUpdate(http2.NewWindowUpdateIR(5, int32(512))),
		alt, f.SerializeUnknown(http2.NewUnknownIR(1, 0xb, 0, []byte("unknown"))),
		f.SerializeGoAway(http2.NewGoAwayIR(3, decoder.NoError, strings.Repeat("debug", 280))),
	}, nil)
	compare(true, 1<<18, 65536, all)
	for i := 0; i <= len(all); i++ {
		compare(true, 1<<18, 65536, all[:i], all[i:])
	}
	for i := 0; i < 1200; i++ {
		data := append([]byte{}, all[:len(all)-1400]...)
		for j := 0; j < i%4; j++ {
			data[prng.Intn(len(data))] = byte(prng.Intn(256))
		}
		cut := prng.Intn(len(data) + 1)
		compare(i%3 != 0, uint32(i%256+1), 4096, data[:cut], data[cut:])
	}
	c.Check(t, "QUICHE_SPDY_REFERENCE", "df84d165ac6b80f09b3c866ebc587ede3b31c3ae7c363729e605760a17327f8f")
}

func TestChromiumALPS(t *testing.T) {
	var c reference.Comparison
	var f http2.Framer
	compare := func(data []byte) {
		c.Op('A')
		c.Input.Data(data)
		d := spdy.NewAlpsDecoder()
		c.Output.U8(byte(d.Decode(data)))
		c.Output.U8(byte(d.ErrorBypass()))
		c.Output.U32(uint32(d.SettingsFrameCount()))
		c.Output.U32(uint32(len(d.Settings())))
		for _, param := range d.Settings().InOrder() {
			c.Output.U32(uint32(param.Parameter))
			c.Output.U32(param.Value)
		}
		c.Output.U32(uint32(len(d.AcceptCH())))
		for _, hint := range d.AcceptCH() {
			c.Output.StringField(hint.Origin)
			c.Output.StringField(hint.Value)
		}
	}
	a := f.SerializeSettings(&http2.SettingsIR{Values: http2.SettingsMap{3: 55, 4: 8192, 8: 1, 0x12: 20}})
	b := f.SerializeSettings(&http2.SettingsIR{Values: http2.SettingsMap{3: 6, 4: 1024, 9: 1}})
	values := []byte("\x00\x09https://a\x00\x09sec-ch-ua\x00\x09https://b\x00\x00")
	for _, id := range []uint32{0, 1} {
		for _, kind := range []decoder.FrameType{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, http2.AcceptCH, 0xff} {
			for _, flags := range []byte{0, 1, 4, 0x80} {
				for n := 0; n <= len(values); n++ {
					mid := f.SerializeUnknown(http2.NewUnknownIR(id, kind, flags, values[:n]))
					compare(bytes.Join([][]byte{a, mid, b}, nil))
				}
			}
		}
	}
	packet := bytes.Join([][]byte{a, f.SerializeUnknown(http2.NewUnknownIR(0, http2.AcceptCH, 0, values)), b}, nil)
	for n := 0; n <= len(packet); n++ {
		compare(packet[:n])
	}
	c.Check(t, "QUICHE_SPDY_REFERENCE", "3913644bcbe21716e29a90892204804d9f63c4d44fefc420479a02eb66372870")
}

func TestChromiumHeaderCoalescer(t *testing.T) {
	var c reference.Comparison
	trace := bufferedTrace{&c.Output, true}
	compare := func(limit uint32, fields ...common.Header) {
		c.Op('H')
		c.Input.U32(limit)
		c.Input.U32(uint32(len(fields)))
		h := spdy.NewHeaderCoalescer(limit)
		h.OnHeaderBlockStart()
		for _, f := range fields {
			c.Input.StringField(f.Name)
			c.Input.StringField(f.Value)
			h.OnHeader(f.Name, f.Value)
			c.Output.Bool(h.ErrorSeen())
		}
		h.OnHeaderBlockEnd(0, 0)
		trace.block(h.ReleaseHeaders())
	}
	status := common.Header{Name: ":status", Value: "200"}
	last := common.Header{Name: "z", Value: "next"}
	for i := 0; i < 256; i++ {
		part := string([]byte{byte(i)})
		compare(512, status, common.Header{Name: "x" + part, Value: "v"}, last)
		compare(512, status, common.Header{Name: ":x" + part, Value: "v"}, last)
		compare(512, status, common.Header{Name: "x", Value: "a" + part + "b"}, last)
		compare(uint32(i), status, common.Header{Name: "cookie", Value: "a"}, last, common.Header{Name: "cookie", Value: "b"}, last)
		compare(uint32(i), last, status)
		compare(uint32(i), status, status, common.Header{Name: "", Value: "x"})
	}
	c.Check(t, "QUICHE_SPDY_REFERENCE", "05d32213f0990c51030bd9592e885b13e3b7f1c311d7a26501609b08e47a6d8c")
}

func TestChromiumPriorityDependencies(t *testing.T) {
	var c reference.Comparison
	trace := bufferedTrace{&c.Output, true}
	prng := rand.New(rand.NewSource(1173983))
	var d spdy.PriorityDependencies
	for i := 0; i < 10000; i++ {
		action := "CUUD"[prng.Intn(4)]
		id := uint32(2*prng.Intn(63) + 1)
		p := byte(prng.Intn(8))
		c.Op(action)
		c.Input.U32(id)
		if action != 'D' {
			c.Input.U8(p)
		}
		switch action {
		case 'C':
			var fields decoder.PriorityFields
			var weight int
			d.OnStreamCreation(id, p, &fields.StreamDependency, &weight, &fields.IsExclusive)
			fields.Weight = uint32(weight)
			trace.dependency(fields)
		case 'U':
			changes := d.OnStreamUpdate(id, p)
			c.Output.U32(uint32(len(changes)))
			for _, change := range changes {
				c.Output.U32(change.ID)
				trace.dependency(decoder.PriorityFields{StreamDependency: change.ParentStreamID, Weight: uint32(change.Weight), IsExclusive: change.Exclusive})
			}
		case 'D':
			d.OnStreamDestruction(id)
		}
	}
	c.Check(t, "QUICHE_SPDY_REFERENCE", "6494a41f1d3915dc4df80c1ced994cfbc7ae031c857a433a0dab1d64ee403d7d")
}

func TestChromiumSpdyReadQueue(t *testing.T) {
	var c reference.Comparison
	prng := rand.New(rand.NewSource(47621))
	for i := 0; i < 320; i++ {
		c.Op('Q')
		var q spdy.ReadQueue
		const steps = 24
		c.Input.U32(steps)
		consume := func(n int, _ spdy.ConsumeSource) { c.Output.U32(uint32(n)) }
		for step := 0; step < steps; step++ {
			var data []byte
			switch {
			case step == steps-1 || step > 4 && prng.Intn(16) == 0:
				c.Input.U8('C')
				q.Clear()
			case step < 3 || prng.Intn(5) < 3:
				size := 1 + prng.Intn(128)
				if i%23 == 0 && step == 0 {
					size = 8192
				}
				payload := make([]byte, size)
				_, _ = prng.Read(payload)
				c.Input.U8('E')
				c.Input.Data(payload)
				buffer := spdy.NewBuffer(payload)
				buffer.AddConsumeCallback(consume)
				q.Enqueue(buffer)
			default:
				size := 1 + prng.Intn(512)
				if i%23 == 0 {
					size = 65536
				}
				c.Input.U8('D')
				c.Input.U32(uint32(size))
				data = make([]byte, size)
				data = data[:q.Dequeue(data)]
			}
			c.Output.U32(0)
			c.Output.Data(data)
			c.Output.U32(uint32(q.TotalSize()))
			c.Output.Bool(q.IsEmpty())
		}
	}
	c.Check(t, "QUICHE_SPDY_REFERENCE", "0f4e2120727bd30083f2bd3a25c2fecad6e1c7363fe20ffa7093a6f2a495cb4a")
}
