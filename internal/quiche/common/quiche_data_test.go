package common

import (
	"bytes"
	"testing"
)

func TestShortDataReaderInput(t *testing.T) {
	for _, v := range []uint64{1, 64, 1 << 14, 1 << 30, VarInt62MaxValue} {
		w := NewDataWriter(make([]byte, 8))
		if !w.WriteVarInt62(v) {
			t.Fatalf("encode %d", v)
		}
		for length := 0; length < w.Length(); length++ {
			r := NewDataReader(w.Data()[:length])
			value := uint64(42)
			if r.ReadVarInt62(&value) || value != 42 || r.Pos() != 0 {
				t.Fatalf("truncated varint %x changed result or position, got %d at %d", r.FullPayload(), value, r.Pos())
			}
			if r.ReadUInt64(&value) || value != 42 || !r.IsDoneReading() {
				t.Fatalf("truncated uint64 %x did not exhaust input, got %d at %d", r.FullPayload(), value, r.Pos())
			}
		}
	}
	r := NewDataReader([]byte{0x40})
	result := []byte("untouched")
	if r.ReadStringPieceVarInt62(&result) || r.Pos() != 0 || string(result) != "untouched" {
		t.Fatal("incomplete length")
	}
	r = NewDataReader([]byte{2, 'a'})
	if r.ReadStringPieceVarInt62(&result) || !r.IsDoneReading() || string(result) != "untouched" {
		t.Fatal("incomplete string")
	}
}

func TestDataReaderLengthBounds(t *testing.T) {
	// A valid VarInt62 length may exceed a 32-bit slice index.
	w := NewDataWriter(make([]byte, 9))
	if !w.WriteVarInt62(1<<32+1) || !w.WriteUInt8('a') {
		t.Fatal("invalid test data")
	}
	r := NewDataReader(w.Data())
	out := []byte("unchanged")
	if r.ReadStringPieceVarInt62(&out) || !r.IsDoneReading() || string(out) != "unchanged" {
		t.Fatal("overlong string length was truncated")
	}
	r = NewDataReader(w.Data())
	if r.Seek(-1) || !r.IsDoneReading() {
		t.Fatal("negative seek")
	}
}

func TestDataReaderViews(t *testing.T) {
	data := []byte{1, 2, 3, 4, 5}
	r := NewDataReader(data)
	if !r.Seek(1) || r.TruncateRemaining(5) || !r.TruncateRemaining(3) {
		t.Fatal("truncate")
	}
	if !bytes.Equal(r.FullPayload(), data[:4]) || !bytes.Equal(r.PreviouslyReadPayload(), data[:1]) ||
		!bytes.Equal(r.PeekRemainingPayload(), data[1:4]) || r.Pos() != 1 {
		t.Fatal("payload views")
	}
	var b []byte
	if !r.ReadStringPiece(&b, 2) || !bytes.Equal(b, data[1:3]) || cap(b) != len(b) {
		t.Fatal("borrowed slice")
	}
	b = append(b, 0)
	if !bytes.Equal(r.ReadRemainingPayload(), []byte{4}) || !r.IsDoneReading() {
		t.Fatal("remaining input was overwritten")
	}
}

func TestDataWriterLengthAndForcedVarInt(t *testing.T) {
	w := NewDataWriter(make([]byte, 2))
	if w.WriteStringPiece16([]byte("a")) || !bytes.Equal(w.Data(), []byte{0, 1}) {
		t.Fatal("failed string body should leave its 16-bit prefix")
	}
	w = NewDataWriter(make([]byte, 1))
	if w.WriteStringPieceVarInt62([]byte("a")) || !bytes.Equal(w.Data(), []byte{1}) {
		t.Fatal("failed string body should leave its varint prefix")
	}
	w = NewDataWriter(make([]byte, 8))
	if w.WriteVarInt62(1<<62) || w.Length() != 0 {
		t.Fatal("overflowing varint")
	}
	// GetVarInt62Len returns 0 on overflow. QUICHE's forced-length path
	// still emits the low bits when padding to a longer representation.
	if !w.WriteVarInt62WithForcedLength(1<<62, 2) ||
		!w.WriteVarInt62WithForcedLength(^uint64(0), 4) ||
		!bytes.Equal(w.Data(), []byte{0x40, 0, 0x80, 0, 0xff, 0xff}) {
		t.Fatalf("forced encodings %x", w.Data())
	}
	if w.WriteVarInt62WithForcedLength(1, 4) || w.WriteVarInt62WithForcedLength(1<<14, 2) || w.Length() != 6 {
		t.Fatal("short destination or invalid width")
	}
}
