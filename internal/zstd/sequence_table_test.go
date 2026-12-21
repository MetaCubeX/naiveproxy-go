package zstd

import (
	"bytes"
	"reflect"
	"testing"
)

func TestDefaultSequenceTables(t *testing.T) {
	var wksp buildFSETableWorkspace
	for _, tc := range []struct {
		norm  []int16
		base  []uint32
		extra []byte
		want  seqTable
	}{
		{llDefaultNorm[:], llBase[:], llBits[:], llDefaultDTable},
		{ofDefaultNorm[:], ofBase[:], ofBits[:], ofDefaultDTable},
		{mlDefaultNorm[:], mlBase[:], mlBits[:], mlDefaultDTable},
	} {
		got := seqTable{cells: make([]seqSymbol, len(tc.want.cells))}
		got.buildFSETable(tc.norm, tc.base, tc.extra, tc.want.tableLog, &wksp)
		// Upstream overlays {1, 1, 1, log} on the precomputed header.
		// The runtime builder writes a single nonzero U32 instead.
		if tc.want.fastMode != 0x01010001 || got.fastMode != 1 ||
			got.tableLog != tc.want.tableLog || !reflect.DeepEqual(got.cells, tc.want.cells) {
			t.Fatalf("generated FSE table differs %+v\n%+v", got, tc.want)
		}
	}
}

func TestSequenceHeaderTables(t *testing.T) {
	d := CreateDCtxAdvanced()
	d.decompressBegin()
	var count int
	// With no previous FSE tables, repeating ML fails after LL and OF
	// have already switched to their default tables.
	if n := d.decodeSeqHeaders(&count, []byte{1, 0x0c}); n != errCorruption ||
		count != 1 || d.llTptr != &llDefaultDTable || d.ofTptr != &ofDefaultDTable || d.mlTptr != &d.entropy.mlTable {
		t.Fatalf("incomplete tables count=%d result=%d", count, n)
	}
	// An extended count followed by one RLE symbol per table.
	src := []byte{0xff, 1, 0, 0x54, 35, 31, 52}
	if n := d.decodeSeqHeaders(&count, src); n != len(src) || count != longNbSeq+1 {
		t.Fatalf("RLE tables count=%d result=%d", count, n)
	}
	if d.llTptr.cells[0].baseValue != llBase[35] || d.ofTptr.cells[0].baseValue != ofBase[31] || d.mlTptr.cells[0].baseValue != mlBase[52] {
		t.Fatal("wrong RLE table")
	}
}

func TestSequenceEndAcrossHistory(t *testing.T) {
	// Two literals, then a match spanning "def" from the previous window
	// and "xydef" from the current prefix. Both copies end exactly at oend.
	history := []byte("abcdef")
	seq := sequence{litLength: 2, matchLength: 8, offset: 5}
	var dst [10]byte
	literals := [2 + wildCopyOverlength]byte{'x', 'y'}
	litPtr := 0
	n := execSequence(dst[:], 0, seq, &litPtr, literals[:2], history)
	if n != len(dst) || litPtr != 2 || string(dst[:]) != "xydefxydef" {
		t.Fatalf("ordinary size=%d litPtr=%d output=%q", n, litPtr, dst)
	}

	dst = [10]byte{}
	litPtr = 6
	copy(dst[litPtr:], "xy")
	n = execSequenceSplitLitBuffer(dst[:], 0, litPtr+2-wildCopyOverlength, seq, &litPtr, dst[:8], history)
	if n != len(dst) || litPtr != 8 || string(dst[:]) != "xydefxydef" {
		t.Fatalf("split size=%d litPtr=%d output=%q", n, litPtr, dst)
	}
}

func TestLiteralWorkspaceReuse(t *testing.T) {
	d := CreateDCtxAdvanced()
	d.decompressBegin()
	d.fParams.blockSizeMax = blockSizeMax
	dst := make([]byte, 1024)
	// With all weights equal to 1, the alphabet of four symbols uses
	// two bits per symbol. The larger block uses two one-bit symbols.
	// Alternate X1 and X2 and reuse each table once without rebuilding.
	for _, tc := range []struct {
		size, bits int
		tree       []byte
		tableType  byte
	}{
		{32, 2, []byte{130, 0x11, 0x10}, 0},
		{1024, 1, []byte{128, 0x10}, 1},
		{32, 2, []byte{130, 0x11, 0x10}, 0},
	} {
		for _, typ := range []symbolEncodingType{setCompressed, setRepeat} {
			src := make([]byte, 4)
			if typ == setCompressed {
				src = append(src, tc.tree...)
			}
			// All four streams contain the highest symbol then an end marker.
			n := tc.size * tc.bits / 32
			src = append(src, byte(n+1), 0, byte(n+1), 0, byte(n+1), 0)
			for i := 0; i < 4; i++ {
				src = append(src, bytes.Repeat([]byte{0xff}, n)...)
				src = append(src, 1)
			}
			le.PutUint32(src, uint32(typ)|2<<2|uint32(tc.size)<<4|uint32(len(src)-4)<<18)
			got := d.decodeLiteralsBlock(src, dst, true)
			want := bytes.Repeat([]byte{byte(1<<tc.bits - 1)}, tc.size)
			if got != len(src) || d.hufPtr.tableType != tc.tableType || !bytes.Equal(d.litPtr, want) {
				t.Fatalf("size %d type %d consumed %d table %d", tc.size, typ, got, d.hufPtr.tableType)
			}
		}
	}
}

func TestXXH64(t *testing.T) {
	for _, tc := range []struct {
		data   string
		digest uint64
	}{
		{"", 0xef46db3751d8e999}, {"a", 0xd24ec4f1a98c6e5b}, {"abc", 0x44bc2cf5ad770999},
		{"The quick brown fox jumps over the lazy dog", 0x0b242d361fda71bc},
	} {
		for i := 0; i <= len(tc.data); i++ {
			var h xxh64
			h.reset(0)
			h.update([]byte(tc.data[:i]))
			h.update([]byte(tc.data[i:]))
			if x := h.digest(); x != tc.digest {
				t.Fatalf("%q %x", tc.data, x)
			}
		}
	}
}

func TestXXH64SeededSplits(t *testing.T) {
	// XXH64_reset/update/digest in the pinned common/xxhash.h.
	var data [255]byte
	for i := range data {
		data[i] = byte(i)
	}
	for _, tc := range []struct {
		n    int
		want uint64
	}{
		{0, 0x7fef5b0c316777ed}, {1, 0x0a9efd78b83ca7a4},
		{7, 0x8b80eabe2289dfaf}, {8, 0x3628c1fc52d8cfda},
		{16, 0x451a6e6a9fe0a5cc}, {31, 0x4dc93917dd69cc0f},
		{32, 0xee4cfa0342f3ee7b}, {33, 0xcb469aa381b2d18b},
		{63, 0x77066d2e3628f795}, {64, 0x5ef63339845139fe},
		{65, 0x1e15b901e0c2d201}, {255, 0xaa880e7a583cbd37},
	} {
		for split := 0; split <= tc.n; split++ {
			var h xxh64
			h.reset(0x123456789abcdef0)
			h.update(data[:split])
			h.update(nil)
			h.update(data[split:tc.n])
			if got := h.digest(); got != tc.want {
				t.Fatalf("n=%d split=%d digest=%016x want=%016x", tc.n, split, got, tc.want)
			}
		}
	}
}

func TestFinalSequenceOffsets(t *testing.T) {
	// For zero literals, offset code 1 and an extra one bit select rep[0]-1.
	// The AArch64 path turns zero into SIZE_MAX before checking the history.
	for _, tc := range []struct {
		code int
		bits []byte
		rep  [repNum]uint64
	}{
		{0, []byte{1}, [repNum]uint64{4, 1, 8}},
		{1, []byte{2}, [repNum]uint64{8, 1, 4}},
		{1, []byte{3}, [repNum]uint64{^uint64(0), 1, 4}},
		{31, []byte{0xff, 0xff, 0xff, 0xff}, [repNum]uint64{0xfffffffc, 1, 4}},
	} {
		s := sequenceState{prevOffset: [repNum]uint64{1, 4, 8}}
		s.stateLL.table = []seqSymbol{{}}
		s.stateML.table = []seqSymbol{{baseValue: 3}}
		s.stateOffb.table = []seqSymbol{{baseValue: ofBase[tc.code], nbAdditionalBits: ofBits[tc.code]}}
		if r := s.dStream.init(tc.bits); r < 0 {
			t.Fatal(r)
		}
		got := s.decodeSequence(true)
		if got.offset != tc.rep[0] || s.prevOffset != tc.rep || !s.dStream.end() {
			t.Fatalf("code=%d bits=%x offset=%x reps=%x consumed=%d", tc.code, tc.bits, got.offset, s.prevOffset, s.dStream.bitsConsumed)
		}
	}
}
