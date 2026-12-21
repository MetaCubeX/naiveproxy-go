package bytestring

import (
	"bytes"
	"testing"
)

func TestCBSOwnership(t *testing.T) {
	buf := []byte("a\x00b")
	var c CBS
	c.Init(buf)
	var s string
	var clone []byte
	if !c.Strdup(&s) || s != "a" || !c.Stow(&clone) || !c.MemEqual(clone) {
		t.Fatal("copy")
	}
	buf[0] = 'c'
	if c.MemEqual(clone) || c.MemEqual(clone[:1]) {
		t.Fatal("alias")
	}
	if c.CopyBytes(make([]byte, 4)) || c.Len() != 3 {
		t.Fatal("consumed on truncation")
	}
	if !c.CopyBytes(clone) || !bytes.Equal(clone, buf) || !c.Stow(&clone) || clone != nil {
		t.Fatal("empty cursor")
	}
}
func TestASN1Cursor(t *testing.T) {
	var c, out CBS
	var tag Tag
	c.Init([]byte{0x30, 3, 2, 1, 0, 1})
	if !c.GetAnyASN1(&out, &tag) || tag != Sequence || out.Len() != 3 || c.Len() != 1 {
		t.Fatal("header")
	}
	if out.GetASN1(nil, Boolean) || out.Len() != 0 {
		t.Fatal("wrong tag must consume full element")
	}
	if c.GetAnyASN1(nil, nil) || c.Len() != 1 {
		t.Fatal("incomplete header must not advance")
	}
	c.Init([]byte{2, 1})
	if c.GetU8LengthPrefixed(&out) || c.Len() != 1 {
		t.Fatal("missing body must consume prefix")
	}
	c.Init([]byte{0x80})
	if c.IsValidASN1RelativeOID() {
		t.Fatal("nonminimal OID component")
	}
}
func TestCBBChildren(t *testing.T) {
	var b, x, y CBB
	var buf []byte
	b.InitFixed([]byte{255, 255, 255, 255})
	if !b.AddU8LengthPrefixed(&x) || !x.AddU8LengthPrefixed(&y) || !y.AddU16(3) || y.Len() != 2 || !b.Flush() {
		t.Fatal("nested")
	}
	if x.Flush() || y.Flush() || !bytes.Equal(b.AsSpan(), []byte{3, 2, 0, 3}) {
		t.Fatal("flushed children")
	}
	if b.AddU8(1) || b.Flush() || b.Finish(&buf) {
		t.Fatal("overflow must stick")
	}
	b.Init(8)
	if b.DidWrite(9) || !b.Flush() {
		t.Fatal("DidWrite error must not stick")
	}
	b.AddU8LengthPrefixed(&x)
	if b.DidWrite(1) || x.Finish(&buf) {
		t.Fatal("active child")
	}
	b.DiscardChild()
	if !b.AddU16(5) || !b.FinishArray(&buf) || !bytes.Equal(buf, []byte{0, 5}) {
		t.Fatal("discard")
	}
}
func TestCBBNestedLengthExpansion(t *testing.T) {
	for _, n := range []int{0, 1, 124, 125, 126, 127, 128, 252, 253, 254, 255, 256, 65535, 65536} {
		// The enclosing TLS vector must include both ASN.1 length fields
		// after CBB_flush grows each header and moves the inner contents.
		var b, vector, sequence, payload CBB
		var pending, wire []byte
		if !b.Init(1) || !b.AddU24LengthPrefixed(&vector) ||
			!vector.AddASN1(&sequence, Sequence) || !sequence.AddASN1(&payload, OctetString) ||
			!payload.Reserve(&pending, n+1) {
			t.Fatalf("initializing %d bytes", n)
		}
		for i := range pending {
			pending[i] = byte(i + 1)
		}
		if payload.Len() != 0 || !payload.DidWrite(n) || !b.Finish(&wire) {
			t.Fatalf("finishing %d bytes", n)
		}
		var input, fields, seq, data CBS
		input.Init(wire)
		if !input.GetU24LengthPrefixed(&fields) || input.Len() != 0 ||
			!fields.GetASN1(&seq, Sequence) || fields.Len() != 0 ||
			!seq.GetASN1(&data, OctetString) || seq.Len() != 0 || data.Len() != n {
			t.Fatalf("incorrect nested lengths for %d bytes", n)
		}
		for i, b := range data.Data() {
			if b != byte(i+1) {
				t.Fatalf("content shifted at %d of %d", i, n)
			}
		}
	}
}

func TestLegacyCursor(t *testing.T) {
	input := []byte{1, 2, 3}
	var out *byte
	fail := func(c *CBS) *byte { c.Skip(1); return nil }
	if D2IFromCBS(&out, &input, 2, fail) != nil || len(input) != 3 {
		t.Fatal("failed d2i advanced input")
	}
	if D2IFromCBS(&out, &input, -1, fail) != nil {
		t.Fatal("negative length")
	}
	parse := func(c *CBS) *byte {
		var v byte
		if !c.GetU8(&v) {
			return nil
		}
		return &v
	}
	if D2IFromCBS(&out, &input, 2, parse) != out || *out != 1 || len(input) != 2 {
		t.Fatal("wrong d2i cursor")
	}
	encode := func(b *CBB) bool { return b.AddU8(7) }
	if I2DFromCBB(0, nil, encode) != 1 {
		t.Fatal("length query")
	}
	next := input
	if I2DFromCBB(1, &next, encode) != 1 || input[0] != 7 || len(next) != 1 {
		t.Fatal("advancing i2d")
	}
}
func TestUnicode(t *testing.T) {
	for _, v := range []uint32{0, 127, 128, 0x7ff, 0x800, 0xd7ff, 0xe000, 0x10000, 0x10fffd} {
		var b CBB
		b.Init(0)
		if !b.AddUTF8(v) || b.Len() != GetUTF8Len(v) {
			t.Fatalf("%x", v)
		}
	}
}

func TestImplicitStringStorage(t *testing.T) {
	var in, out CBS
	storage := []byte{0xff}
	primitive := []byte{0x80, 2, 1, 2}
	in.Init(primitive)
	if !in.GetASN1ImplicitString(&out, &storage, ContextSpecific, OctetString) ||
		storage != nil || in.Len() != 0 || !out.MemEqual([]byte{1, 2}) {
		t.Fatal("primitive string")
	}
	primitive[2] = 7
	if out.Data()[0] != 7 {
		t.Fatal("primitive string was copied")
	}

	constructed := []byte{0xa0, 6, 4, 1, 1, 4, 1, 2}
	in.Init(constructed)
	if !in.GetASN1ImplicitString(&out, &storage, ContextSpecific, OctetString) ||
		in.Len() != 0 || !bytes.Equal(storage, []byte{1, 2}) || !out.MemEqual(storage) {
		t.Fatal("constructed string")
	}
	constructed[4] = 8
	storage[1] = 9
	if !out.MemEqual([]byte{1, 9}) {
		t.Fatal("constructed string does not reference the combined storage")
	}
	in.Init([]byte{0xa0, 6, 4, 1, 1, 2, 1, 2})
	if in.GetASN1ImplicitString(&out, &storage, ContextSpecific, OctetString) ||
		!out.MemEqual([]byte{1, 9}) || !bytes.Equal(storage, []byte{1, 9}) {
		t.Fatal("invalid inner tag changed the outputs")
	}
}

func TestFlushSetOfChild(t *testing.T) {
	var outer, set CBB
	if !outer.Init(0) || !outer.AddASN1(&set, Set) || !set.AddASN1Uint64(2) ||
		!set.AddASN1Uint64(1) || !set.FlushASN1SetOf() || !outer.Flush() {
		t.Fatal("building set")
	}
	if got := outer.AsSpan(); !bytes.Equal(got, []byte{0x31, 6, 2, 1, 1, 2, 1, 2}) {
		t.Fatalf("DER ordering: %x", got)
	}
}
