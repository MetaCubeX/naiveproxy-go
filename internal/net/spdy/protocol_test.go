package spdy

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

func TestHeaderCoalescer(t *testing.T) {
	for _, tcase := range []struct {
		max     uint32
		h       common.Headers
		invalid bool
	}{
		{42, common.Headers{{Name: ":status", Value: "200"}}, false},
		{41, common.Headers{{Name: ":status", Value: "200"}}, true},
		{100, common.Headers{{Name: "", Value: "v"}}, true},
		{100, common.Headers{{Name: ":", Value: "v"}}, true},
		{100, common.Headers{{Name: "x-a", Value: "2"}, {Name: ":status", Value: "200"}}, true},
		{100, common.Headers{{Name: "Foo", Value: "bar"}}, true},
		{100, common.Headers{{Name: "bad name", Value: "x"}}, true},
		{100, common.Headers{{Name: "tab", Value: "a\tb"}}, false},
		{100, common.Headers{{Name: "field", Value: "a\nb"}}, true},
		{100, common.Headers{{Name: "foo", Value: "\x7f"}}, true},
		{100, common.Headers{{Name: "foo", Value: "\x80\xff"}}, false},
	} {
		c := NewHeaderCoalescer(tcase.max)
		c.OnHeaderBlockStart()
		for _, h := range tcase.h {
			c.OnHeader(h.Name, h.Value)
		}
		c.OnHeaderBlockEnd(0, 0)
		if c.ErrorSeen() != tcase.invalid {
			t.Errorf("%v got invalid=%v", tcase.h, c.ErrorSeen())
		}
	}
	c := NewHeaderCoalescer(1000)
	for _, f := range (common.Headers{{Name: ":status", Value: "200"}, {Name: "set-cookie", Value: "a"}, {Name: "cookie", Value: "b"}, {Name: "set-cookie", Value: "c"}, {Name: "cookie", Value: "d"}}) {
		c.OnHeader(f.Name, f.Value)
	}
	block := c.ReleaseHeaders()
	want := common.Headers{{Name: ":status", Value: "200"}, {Name: "set-cookie", Value: "a\x00c"}, {Name: "cookie", Value: "b; d"}}
	if got := headerblock.Consolidated(block); !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
}

func TestALPS(t *testing.T) {
	var f http2.Framer
	a := f.SerializeSettings(&http2.SettingsIR{Values: http2.SettingsMap{decoder.MaxFrameSize: 16384}})
	b := f.SerializeSettings(&http2.SettingsIR{Values: http2.SettingsMap{decoder.MaxFrameSize: 65536, 0xaa: 27}})
	accept := f.SerializeUnknown(http2.NewUnknownIR(0, http2.AcceptCH, 0, []byte("\x00\x01a\x00\x01b")))
	for _, test := range []struct {
		data []byte
		want AlpsError
	}{
		{nil, AlpsNoError}, {a[:8], AlpsNotOnFrameBoundary},
		{f.SerializeSettings(&http2.SettingsIR{IsAck: true}), AlpsSettingsWithAck},
		{f.SerializeData(&http2.DataIR{StreamID: 1, Data: nil, Fin: true}), AlpsForbiddenFrame},
		{f.SerializeUnknown(http2.NewUnknownIR(1, http2.AcceptCH, 0, nil)), AlpsAcceptCHInvalidStream},
		{f.SerializeUnknown(http2.NewUnknownIR(0, http2.AcceptCH, 4, nil)), AlpsAcceptCHWithFlags},
		{f.SerializeUnknown(http2.NewUnknownIR(1, decoder.Continuation, 4, nil)), AlpsFramingError},
		{f.SerializeUnknown(http2.NewUnknownIR(1, decoder.Headers, 4, []byte{0x88})), AlpsForbiddenFrame},
	} {
		if got := NewAlpsDecoder().Decode(test.data); got != test.want {
			t.Errorf("ALPS %x: %d want %d", test.data, got, test.want)
		}
	}
	d := NewAlpsDecoder()
	malformed := f.SerializeUnknown(http2.NewUnknownIR(0, http2.AcceptCH, 0, []byte("\x00\x01x\x00")))
	if d.Decode(bytes.Join([][]byte{a, accept, b, malformed}, nil)) != AlpsNoError || d.acceptCHParser.errorBypass != AlpsAcceptCHMalformed || d.SettingsFrameCount() != 2 || d.GetSettings()[decoder.MaxFrameSize] != 65536 || d.GetSettings()[0xaa] != 27 || !reflect.DeepEqual(d.GetAcceptCH(), []AcceptCH{{"a", "b"}}) {
		t.Fatal("settings merge or ACCEPT_CH")
	}
}

func TestALPSAcceptCHPayloadLifetime(t *testing.T) {
	payload := []byte("\x00\x01a\x00\x01b\x00\x01c\x00\x03x")
	remaining := payload
	var piece []byte
	if !readUint16PrefixedStringPiece(&remaining, &piece) || len(piece) != 1 ||
		cap(piece) != 1 || &piece[0] != &payload[2] || len(remaining) != len(payload)-3 {
		t.Fatal("expected a bounded view of the first origin")
	}

	var parser acceptCHParser
	parser.OnFramePayload(payload)
	for i := range payload {
		payload[i] = 0
	}
	if parser.err != AlpsNoError || parser.errorBypass != AlpsAcceptCHMalformed ||
		!reflect.DeepEqual(parser.getAcceptCH(), []AcceptCH{{"a", "b"}}) {
		t.Fatal("only complete origin/value pairs should be retained after the frame is released")
	}
}

func TestPriorityDependencies(t *testing.T) {
	var p PriorityDependencies
	for _, c := range []struct {
		id, parent uint32
		priority   uint8
		weight     int
	}{
		{1, 0, 3, 147}, {3, 1, 3, 147}, {5, 0, 0, 256}, {7, 5, 2, 183}, {9, 3, 4, 110},
	} {
		var parentStreamID uint32
		var weight int
		var exclusive bool
		p.OnStreamCreation(c.id, c.priority, &parentStreamID, &weight, &exclusive)
		if parentStreamID != c.parent || weight != c.weight || !exclusive {
			t.Fatal(c, parentStreamID, weight, exclusive)
		}
	}
	got := p.OnStreamUpdate(1, 0)
	if len(got) != 2 || got[0].ID != 3 || got[0].ParentStreamID != 7 || got[1].ID != 1 || got[1].ParentStreamID != 5 {
		t.Fatal(got)
	}
	p.OnStreamDestruction(3)
	p.OnStreamDestruction(1)
	var parent uint32
	var weight int
	var exclusive bool
	p.OnStreamCreation(11, 3, &parent, &weight, &exclusive)
	if parent != 7 {
		t.Fatal(parent)
	}
	parent, weight, exclusive = 123, 45, false
	p.OnStreamCreation(11, 2, &parent, &weight, &exclusive)
	if parent != 123 || weight != 45 || exclusive {
		t.Fatal("duplicate stream changed outputs")
	}
}
func TestReadQueue(t *testing.T) {
	var q ReadQueue
	q.Enqueue(NewBuffer([]byte("ab")))
	q.Enqueue(NewBuffer([]byte("cde")))
	dst := make([]byte, 4)
	if q.Dequeue(dst) != 4 || string(dst) != "abcd" || q.TotalSize() != 1 || q.IsEmpty() {
		t.Fatal(q)
	}
	if q.Dequeue(dst) != 1 || dst[0] != 'e' || !q.IsEmpty() {
		t.Fatal(q)
	}
	q.Clear()
}
