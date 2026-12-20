package http2

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

func TestParseSettingsID(t *testing.T) {
	for _, id := range []decoder.SettingsParameter{0, 1, 6, 7, 8, 9, 10, ExperimentScheduler, 65535} {
		known := knownSettingsID(0xcccc)
		valid := parseSettingsID(id, &known)
		expected := id >= decoder.HeaderTableSize && id <= DeprecateHTTP2Priorities && id != 7 || id == ExperimentScheduler
		if valid != expected {
			t.Fatalf("setting %d: parsed=%t", id, valid)
		}
		// ID 7 is in the numeric range and is assigned before the switch.
		want := knownSettingsID(0xcccc)
		if expected || id == 7 {
			want = knownSettingsID(id)
		}
		if known != want {
			t.Fatalf("setting %d: assigned %d, want %d", id, known, want)
		}
	}
}

func TestFramePayloadOwnership(t *testing.T) {
	payload := []byte("a\x00b")
	data := NewDataIR(1, payload)
	unknown := NewUnknownIR(1, 0x8a, 0, payload)
	payload[0] = 'X'
	framer := NewFramer(EnableCompression)
	for _, ir := range []FrameIR{data, unknown} {
		if got := framer.SerializeFrame(ir)[decoder.FrameHeaderSize:]; string(got) != "a\x00b" {
			t.Fatalf("%T retained the caller's payload, got %q", ir, got)
		}
	}
}

func TestFrameSerializationVisitor(t *testing.T) {
	settings := NewSettingsIR()
	settings.AddSetting(decoder.EnablePush, 1)
	settings.AddSetting(decoder.HeaderTableSize, -1)
	data := NewDataIR(1, []byte("test"))
	data.SetPaddingLen(1)
	headers := NewHeadersIR(3, headerblock.New(common.Headers{{Name: ":status", Value: "200"}}))
	if headers.Weight != 16 || headers.HasPriority || headers.Fin {
		t.Fatal("unexpected HEADERS defaults")
	}
	var visitorFramer, directFramer Framer
	check := func(ir FrameIR, want []byte) {
		t.Helper()
		got := visitorFramer.SerializeFrame(ir)
		if !bytes.Equal(got, want) {
			t.Fatalf("%T: got %x, want %x", ir, got, want)
		}
	}
	check(data, directFramer.SerializeData(data))
	rst := NewRstStreamIR(1, decoder.Cancel)
	check(rst, directFramer.SerializeRstStream(rst))
	check(settings, directFramer.SerializeSettings(settings))
	ping := NewPingIR(0x0123456789abcdef)
	check(ping, directFramer.SerializePing(ping))
	goaway := NewGoAwayIR(1, decoder.ProtocolError, "bad frame")
	check(goaway, directFramer.SerializeGoAway(goaway))
	check(headers, directFramer.SerializeHeaders(headers))
	window := NewWindowUpdateIR(1, 4321)
	check(window, directFramer.SerializeWindowUpdate(window))
	priority := NewPriorityIR(3, 1, 256, true)
	check(priority, directFramer.SerializePriority(priority))
	update := NewPriorityUpdateIR(7, 3, "u=7")
	check(update, directFramer.SerializePriorityUpdate(update))
	if frame := visitorFramer.SerializeFrame(update); binary.BigEndian.Uint32(frame[5:9]) != 7 || binary.BigEndian.Uint32(frame[9:13]) != 3 {
		t.Fatalf("PRIORITY_UPDATE IDs: %x", frame)
	}
	unknown := NewUnknownIR(7, 0x8a, 1, []byte("opaque"))
	check(unknown, directFramer.SerializeUnknown(unknown))
}

func TestContinuationCarriesEndHeadersAfterPadding(t *testing.T) {
	framer := NewFramer(DisableCompression)
	headers := NewHeadersIR(3, headerblock.New(common.Headers{{Name: "x", Value: strings.Repeat("v", MaxControlFrameSendSize)}}))
	headers.HasPriority = true
	headers.Fin = true
	headers.SetPaddingLen(256)
	frame := framer.SerializeFrame(headers)
	if len(frame) <= MaxControlFrameSendSize+decoder.FrameHeaderSize {
		t.Fatalf("missing continuation, size %d", len(frame))
	}
	first, second := frame[:MaxControlFrameSendSize], frame[MaxControlFrameSendSize:]
	if first[4] != decoder.FlagPriority|decoder.FlagPadded|decoder.FlagEndStream || first[9] != 255 || !bytes.Equal(first[len(first)-255:], make([]byte, 255)) {
		t.Fatal("invalid first fragment or padding")
	}
	if second[3] != byte(decoder.Continuation) || second[4] != decoder.FlagEndHeaders || binary.BigEndian.Uint32(second[5:9]) != headers.StreamID {
		t.Fatalf("continuation header %x", second[:9])
	}
}
