package decoder

import (
	"math/rand"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/internal/reference"
)

type trace struct {
	*reference.Buffer
	accept bool
}

func (t *trace) header(h FrameHeader) {
	t.U32(h.PayloadLength)
	t.U8(byte(h.Type))
	t.U8(h.Flags)
	t.U32(h.StreamID)
}
func (t *trace) OnFrameHeader(h FrameHeader) bool {
	t.U8(1)
	t.header(h)
	return t.accept
}
func (t *trace) OnDataStart(h FrameHeader) {
	t.U8(2)
	t.header(h)
}
func (t *trace) OnDataPayload(d []byte) {
	t.U8(3)
	t.Data(d)
}
func (t *trace) OnDataEnd() {
	t.U8(4)
}
func (t *trace) OnHeadersStart(h FrameHeader) {
	t.U8(5)
	t.header(h)
}
func (t *trace) OnHeadersPriority(p PriorityFields) {
	t.U8(6)
	t.U32(p.StreamDependency)
	t.Bool(p.IsExclusive)
	t.U32(p.Weight)
}
func (t *trace) OnHpackFragment(d []byte) {
	t.U8(7)
	t.Data(d)
}
func (t *trace) OnHeadersEnd() {
	t.U8(8)
}
func (t *trace) OnPriorityFrame(h FrameHeader, p PriorityFields) {
	t.U8(9)
	t.header(h)
	t.U32(p.StreamDependency)
	t.Bool(p.IsExclusive)
	t.U32(p.Weight)
}
func (t *trace) OnContinuationStart(h FrameHeader) {
	t.U8(10)
	t.header(h)
}
func (t *trace) OnContinuationEnd() {
	t.U8(11)
}
func (t *trace) OnPadLength(n int) {
	t.U8(12)
	t.U32(uint32(n))
}
func (t *trace) OnPadding(d []byte) {
	t.U8(13)
	t.Data(d)
}
func (t *trace) OnRstStream(h FrameHeader, e ErrorCode) {
	t.U8(14)
	t.header(h)
	t.U32(uint32(e))
}
func (t *trace) OnSettingsStart(h FrameHeader) {
	t.U8(15)
	t.header(h)
}
func (t *trace) OnSetting(s SettingFields) {
	t.U8(16)
	t.U32(uint32(s.Parameter))
	t.U32(s.Value)
}
func (t *trace) OnSettingsEnd() {
	t.U8(17)
}
func (t *trace) OnSettingsAck(h FrameHeader) {
	t.U8(18)
	t.header(h)
}
func (t *trace) OnPushPromiseStart(h FrameHeader, r PushPromiseFields, n int) {
	t.U8(19)
	t.header(h)
	t.U32(r.PromisedStreamID)
	t.U32(uint32(n))
}
func (t *trace) OnPushPromiseEnd() {
	t.U8(20)
}
func (t *trace) OnPing(h FrameHeader, g PingFields) {
	t.U8(21)
	t.header(h)
	t.Data(g[:])
}
func (t *trace) OnPingAck(h FrameHeader, g PingFields) {
	t.U8(22)
	t.header(h)
	t.Data(g[:])
}
func (t *trace) OnGoAwayStart(h FrameHeader, w GoAwayFields) {
	t.U8(23)
	t.header(h)
	t.U32(w.LastStreamID)
	t.U32(uint32(w.ErrorCode))
}
func (t *trace) OnGoAwayOpaqueData(d []byte) {
	t.U8(24)
	t.Data(d)
}
func (t *trace) OnGoAwayEnd() {
	t.U8(25)
}
func (t *trace) OnWindowUpdate(h FrameHeader, u uint32) {
	t.U8(26)
	t.header(h)
	t.U32(uint32(u))
}
func (t *trace) OnAltSvcStart(h FrameHeader, n int, m int) {
	t.U8(27)
	t.header(h)
	t.U32(uint32(n))
	t.U32(uint32(m))
}
func (t *trace) OnAltSvcOriginData(d []byte) {
	t.U8(28)
	t.Data(d)
}
func (t *trace) OnAltSvcValueData(d []byte) {
	t.U8(29)
	t.Data(d)
}
func (t *trace) OnAltSvcEnd() {
	t.U8(30)
}
func (t *trace) OnPriorityUpdateStart(h FrameHeader, a PriorityUpdateFields) {
	t.U8(31)
	t.header(h)
	t.U32(a.PrioritizedStreamID)
}
func (t *trace) OnPriorityUpdatePayload(d []byte) {
	t.U8(32)
	t.Data(d)
}
func (t *trace) OnPriorityUpdateEnd() {
	t.U8(33)
}
func (t *trace) OnUnknownStart(h FrameHeader) {
	t.U8(34)
	t.header(h)
}
func (t *trace) OnUnknownPayload(d []byte) {
	t.U8(35)
	t.Data(d)
}
func (t *trace) OnUnknownEnd() {
	t.U8(36)
}
func (t *trace) OnPaddingTooLong(h FrameHeader, n int) {
	t.U8(37)
	t.header(h)
	t.U32(uint32(n))
}
func (t *trace) OnFrameSizeError(h FrameHeader) {
	t.U8(38)
	t.header(h)
}

func TestDecodeFrames(t *testing.T) {
	var c reference.Comparison
	prng := rand.New(rand.NewSource(97531))
	compare := func(accept bool, max int, parts ...[]byte) {
		c.Op('D')
		c.Input.Bool(accept)
		c.Input.U32(uint32(max))
		c.Input.U32(uint32(len(parts)))
		d := NewFrameDecoder(&trace{&c.Output, accept})
		d.SetMaximumPayloadSize(max)
		for _, part := range parts {
			c.Input.Data(part)
			b := New(part)
			for {
				status := d.DecodeFrame(&b)
				c.Output.U8(0)
				c.Output.U8(byte(status))
				c.Output.U32(uint32(b.Offset()))
				c.Output.Bool(d.IsDiscardingPayload())
				if !b.HasData() && (!d.IsDiscardingPayload() || d.RemainingPayload()+d.RemainingPadding() != 0) {
					break
				}
			}
		}
	}
	for _, kind := range []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 255} {
		for _, flags := range []byte{0, 1, 4, 8, 0x20, 0x28, 0xff} {
			for n := 0; n <= 16; n++ {
				data := make([]byte, n+9)
				prng.Read(data)
				data[0], data[1], data[2], data[3], data[4] = 0, 0, byte(n), kind, flags
				if n > 0 && flags&FlagPadded != 0 && n%4 != 0 {
					data[9] = byte(n % 3)
				}
				if kind == 10 && n >= 2 && n%4 != 0 {
					data[9] = 0
					data[10] = byte(n / 2)
				}
				compare(true, DefaultMaxFrameSize, data)
				for split := 0; split <= len(data); split++ {
					compare(true, DefaultMaxFrameSize, data[:split], nil, data[split:])
				}
				compare(false, DefaultMaxFrameSize, data[:9], data[9:])
				compare(true, 5, data[:9], data[9:])
			}
		}
	}
	for i := 0; i < 4000; i++ {
		var buf []byte
		for j := 0; j < 4; j++ {
			n := prng.Intn(64)
			part := make([]byte, n+9)
			prng.Read(part)
			part[0], part[1], part[2], part[3] = 0, 0, byte(n), byte(prng.Intn(20))
			if n > 0 && prng.Intn(2) == 0 {
				part[9] %= byte(n)
			}
			buf = append(buf, part...)
		}
		var chunks [][]byte
		for len(buf) > 0 {
			size := prng.Intn(18) + 1
			if size > len(buf) {
				size = len(buf)
			}
			chunks = append(chunks, buf[:size])
			buf = buf[size:]
		}
		compare(true, prng.Intn(90), chunks...)
	}
	c.Check(t, "QUICHE_DECODER_REFERENCE", "fb34804f9937d260560158544f09dadcc594cafe5b47bcc7fd4536fcef0f4b5e")
}
func TestHeadersPayloadStateOrder(t *testing.T) {
	for i, code := range []headersPayloadState{
		headersReadPadLength, headersStartDecodingPriorityFields,
		headersReadPayload, headersSkipPadding, headersResumeDecodingPriorityFields,
	} {
		if int(code) != i {
			t.Fatalf("HEADERS payload state %d = %d", i, code)
		}
	}
}
