package core

import (
	"bytes"
	"math/rand"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/testutil/reference"
)

// Compare boundaries of individual WriteOrBufferData calls and outer
// QuicConnection::ScopedPacketFlusher lifetimes, in addition to wire bytes.
type sendTrace struct {
	streamFrameHandler
	*reference.Buffer
	id    byte
	depth int
}

func (w *sendTrace) ScopedPacketFlusher() func() {
	w.depth++
	return func() {
		w.depth--
		if w.depth == 0 {
			w.U8('F')
		}
	}
}
func (w *sendTrace) WriteOrBufferData(data []byte, fin bool) {
	if fin || w.depth == 0 {
		panic("unexpected unscoped or final critical stream write")
	}
	w.U8('W')
	w.U8(w.id)
	w.Data(data)
}
func (*sendTrace) BufferedDataBytes() uint64 { return 0 }

func TestH3SendControlReference(t *testing.T) {
	var c reference.Comparison
	random := rand.New(rand.NewSource(237627))
	for i := 0; i < 400; i++ {
		c.Op('S')
		entropy := make([]byte, 15)
		_, _ = random.Read(entropy)
		if i == 0 {
			for j := range entropy {
				entropy[j] = 0
			}
		}
		c.Input.Data(entropy)
		settings := SettingsFrame{
			SettingsQpackMaxTableCapacity: uint64(random.Intn(1 << 19)),
			SettingsQpackBlockedStreams:   uint64(random.Intn(128)),
			SettingsMaxFieldSectionSize:   uint64(random.Intn(1 << 24)),
			SettingsH3Datagram:            1,
		}
		if i%5 == 0 {
			settings = nil
		}
		c.Input.U8(byte(len(settings)))
		for _, id := range [...]uint64{SettingsQpackMaxTableCapacity, SettingsMaxFieldSectionSize, SettingsQpackBlockedStreams, SettingsH3Datagram} {
			if value, ok := settings[id]; ok {
				c.Input.U64(id)
				c.Input.U64(value)
			}
		}
		out := &c.Output
		ctrl := newSendControlStream(&sendTrace{Buffer: out, id: 2}, settings, NewQuicheRandom(bytes.NewReader(entropy)))
		enc := newQpackSendStream(&sendTrace{Buffer: out, id: 10}, QpackEncoderStream)
		dec := newQpackSendStream(&sendTrace{Buffer: out, id: 6}, QpackDecoderStream)
		const steps = 14
		c.Input.U32(steps)
		for j := 0; j < steps; j++ {
			op := "PSPGED"[random.Intn(6)]
			c.Input.U8(op)
			var err error
			switch op {
			case 'S':
				err = ctrl.MaybeSendSettingsFrame()
			case 'P':
				id := random.Uint32() &^ 3
				p := HttpStreamPriority{Urgency: int32(random.Intn(8)), Incremental: random.Intn(2) == 1}
				c.Input.U32(id)
				c.Input.U8(byte(p.Urgency))
				c.Input.Bool(p.Incremental)
				err = ctrl.WritePriorityUpdate(id, p)
			case 'G':
				id := random.Uint32() &^ 3
				c.Input.U32(id)
				err = ctrl.SendGoAway(id)
			case 'E', 'D':
				data := make([]byte, random.Intn(128)+1)
				_, _ = random.Read(data)
				c.Input.Data(data)
				w := enc
				if op == 'D' {
					w = dec
				}
				w.WriteStreamData(data)
			}
			if err != nil {
				t.Fatalf("operation %c: %v", op, err)
			}
		}
	}
	c.Check(t, "QUICHE_HTTP3_REFERENCE", "dbe27aa14bbc1fccf1c6ee65a00d6a42f8c661022a2b2dc522c550394a17f89b")
}

type receiveTrace struct {
	*SpdySession
	*reference.Buffer
}

func (r receiveTrace) OnSettingsFrame(frame SettingsFrame) bool {
	if !r.SpdySession.OnSettingsFrame(frame) {
		return false
	}
	r.U8('S')
	r.Data(r.cryptoStream.receivedApplicationState)
	return true
}

func (r receiveTrace) OnHttp3GoAway(id uint64) { r.U8('G'); r.U64(id) }
func (r receiveTrace) OnOriginFrame(f OriginFrame) {
	r.U8('O')
	r.Data(SerializeOriginFrame(f))
}
func (r receiveTrace) OnAcceptCHFrameReceivedViaAlps(AcceptCHFrame) {
	panic("ALPS callback on control stream")
}

func (r receiveTrace) OnAcceptCHFrame(f AcceptCHFrame) {
	r.U8('A')
	r.Data(SerializeAcceptCHFrame(f))
}
func (r receiveTrace) markConsumed(n uint64) { r.U8('M'); r.U64(n) }

func TestH3ReceiveControlReference(t *testing.T) {
	var c reference.Comparison
	check := func(parts ...[]byte) {
		c.Op('R')
		c.Input.U32(uint32(len(parts)))
		s := newTestSpdySession(1 << 18)
		trace := receiveTrace{s, &c.Output}
		ctrl := newReceiveControlStream(newPendingStream(3, s.Session), trace)
		ctrl.sequencer.stream = &controlInput{ctrl, trace.markConsumed}
		for _, data := range parts {
			c.Input.Data(data)
			deliverControl(ctrl.Stream, data)
			c.Output.U8(0)
			if s.Err() != nil {
				closeFrame := s.Err().(*ConnectionError)
				c.Output.U32(uint32(closeFrame.internal))
				c.Output.StringField(closeFrame.Reason)
			} else {
				c.Output.U32(0)
				c.Output.StringField("")
			}
		}
	}
	// Vary delivery boundaries around the original control-stream visitor.
	// Use valid session-level SETTINGS and GOAWAY values here. Their policy
	// is tested separately in TestH3ResumedSettings and TestH3ControlStream.
	settings := SerializeSettingsFrame(SettingsFrame{1: 4096, 7: 16, 6: 65536, 0x33: 1})
	origin := SerializeOriginFrame(OriginFrame{[]string{"https://proxy.example", "https://p.test:8811"}})
	hints := SerializeAcceptCHFrame(AcceptCHFrame{[]AcceptCHPair{{"https://proxy.example", "sec-ch-ua"}}})
	priority := SerializePriorityUpdateFrame(PriorityUpdateFrame{8, "u=7, i"})
	goaway := SerializeGoAwayFrame(GoAwayFrame{4})
	unknown := append(testFrameHeader(2, 0x40), 1, 2)
	metadata := append(SerializeMetadataFrameHeader(1), 'x')
	valid := bytes.Join([][]byte{settings, origin, origin, hints, priority, unknown, metadata, goaway}, nil)
	for _, suffix := range [][]byte{
		nil, settings, SerializePriorityUpdateFrame(PriorityUpdateFrame{12, "u="}),
		{0, 3, 1, 2, 3}, {1, 1, 5}, {2, 0}, {3, 1, 0}, {5, 0}, {6, 0}, {8, 0}, {9, 0}, {13, 1, 1},
		{7, 0}, {12, 2, 0, 2}, {0x40, 0x89, 1, 4},
	} {
		wire := append(bytes.Clone(valid), suffix...)
		for i := 0; i <= len(wire); i++ {
			check(wire[:i], wire[i:])
		}
	}
	for _, frame := range [][]byte{origin, hints, priority, goaway, unknown, metadata, {0, 1, 'a'}, {1, 0}, {13, 0}, {4, 4, 1, 1, 1, 2}} {
		for i := 0; i <= len(frame); i++ {
			check(frame[:i], frame[i:], settings)
		}
	}
	c.Check(t, "QUICHE_HTTP3_REFERENCE", "7b0daa0b2f8022b1f30d8f7b8a9c9f6b72ff7d76d07a120b946118bee6d45897")
}
