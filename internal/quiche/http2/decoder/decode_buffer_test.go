package decoder

import "testing"

func TestDecodeBufferSubsetBoundsBorrowedView(t *testing.T) {
	db := New([]byte{0, 1, 2, 3})
	db.AdvanceCursor(1)
	sub := db.Subset(2)
	data := sub.Cursor()
	if len(data) != 2 || cap(data) != 2 {
		t.Fatalf("subset view has len=%d cap=%d", len(data), cap(data))
	}
	sub.AdvanceCursor(len(data))
	sub.Commit()
	if db.DecodeUInt8() != 3 {
		t.Fatal("subset consumed trailing data")
	}
}

func TestDecodeBufferSubsetConsumesOnlyReadBytes(t *testing.T) {
	db := New([]byte{0, 1, 2, 3, 4})
	db.AdvanceCursor(1)
	sub := db.Subset(400)
	if sub.FullSize() != 4 || sub.DecodeUInt16() != 0x0102 || db.Offset() != 1 {
		t.Fatalf("base=%d subset=%d/%d", db.Offset(), sub.Offset(), sub.FullSize())
	}
	sub.Commit()
	if db.Offset() != 3 || db.DecodeUInt16() != 0x0304 || !db.Empty() {
		t.Fatalf("base=%d/%d", db.Offset(), db.FullSize())
	}
}
