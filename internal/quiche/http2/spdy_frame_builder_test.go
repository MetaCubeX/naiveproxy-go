package http2

import (
	"bytes"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

func TestBuilderRetainsFrameOffsetsAndCapacity(t *testing.T) {
	builder := NewFrameBuilder(2*decoder.FrameHeaderSize + 3)
	if !builder.BeginNewFrameWithLength(decoder.Headers, 0, 3, 1) || !builder.WriteUInt8(0x82) {
		t.Fatal("failed to start HEADERS")
	}
	if !builder.BeginNewFrameWithLength(decoder.Continuation, decoder.FlagEndHeaders, 3, 2) {
		t.Fatal("failed to append CONTINUATION")
	}
	if builder.offset != 10 || builder.length != 9 || builder.totalLength() != 19 {
		t.Fatalf("frame offset %d, frame length %d, total %d", builder.offset, builder.length, builder.totalLength())
	}
	if builder.writeUInt24(0x123456) || builder.seek(lengthMask+1) || builder.totalLength() != 19 {
		t.Fatal("out-of-range write advanced buffer")
	}
	if !builder.writeUInt16(0x8486) || builder.WriteUInt8(0) {
		t.Fatal("unexpected capacity")
	}
	got := builder.Take()
	want := []byte{0, 0, 1, 1, 0, 0, 0, 0, 3, 0x82, 0, 0, 2, 9, 4, 0, 0, 0, 3, 0x84, 0x86}
	if !bytes.Equal(got, want) || builder.totalLength() != 0 || len(builder.buffer) != 0 {
		t.Fatalf("take returned %x, length after take %d", got, builder.totalLength())
	}
}
