package zstd

import (
	"bytes"
	"math/bits"
	"os"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/testutil/codec"
)

type tester struct {
	s    *DStream
	code [1]int
}

func newDStream(maxWindowLog int) *DStream {
	dctx := CreateDCtxAdvanced()
	if dctx.SetParameter(WindowLogMax, maxWindowLog) < 0 {
		return nil
	}
	return dctx
}

func newTester(max int) codec.Stream { return &tester{s: newDStream(max)} }
func (t *tester) Step(src, dst []byte) (int, int, bool, []int) {
	n, w, r := t.s.DecompressStream(src, dst)
	t.code[0] = r
	return n, w, r <= 0, t.code[:]
}

func sample(data []byte, l, w, f int) codec.Sample {
	return codec.Sample{Data: data, Level: l, Window: w, Flags: f}
}

func checkFrame(t *testing.T, s codec.Sample, src []byte) {
	t.Helper()
	for _, step := range []int{len(src), 317} {
		d := newDStream(23)
		dst := make([]byte, len(s.Data))
		pos, total := 0, 0
		for {
			end := pos + step
			if end > len(src) {
				end = len(src)
			}
			n, w, r := d.DecompressStream(src[pos:end], dst[total:])
			total += w
			pos += n
			if r < 0 || r > 0 && n == 0 && w == 0 {
				t.Fatalf("level=%d win=%d flags=%d step=%d input=%d/%d output=%d/%d status=%d", s.Level, s.Window, s.Flags, step, pos, len(src), total, len(s.Data), r)
			}
			if r == 0 {
				break
			}
		}
		if pos != len(src) || total != len(dst) || !bytes.Equal(dst, s.Data) {
			t.Fatalf("level=%d win=%d flags=%d step=%d used=%d written=%d", s.Level, s.Window, s.Flags, step, pos, total)
		}
	}
}

func TestWindowLogMax(t *testing.T) {
	// ZSTD_WINDOWLOG_MAX follows the width of size_t.
	maxLog := 31
	if bits.UintSize == 32 {
		maxLog = 30
	}
	for _, log := range []int{30, 31, 32} {
		if ok := newDStream(log) != nil; ok != (log <= maxLog) {
			t.Errorf("window log %d accepted by SetParameter: %t", log, ok)
		}
		src := []byte{0x28, 0xb5, 0x2f, 0xfd, 0, byte(log-10) << 3}
		want := 0
		if log > maxLog {
			want = ErrWindowTooLarge
		}
		if got := getFrameHeaderAdvanced(&frameHeader{}, src); got != want {
			t.Errorf("window log %d in frame header: got %d, want %d", log, got, want)
		}
	}
}

func TestDecompressStream(t *testing.T) {
	ref := os.Getenv("ZSTD_REFERENCE")
	certs, err := os.ReadFile("../net/cert/chrome_root_store.bin")
	if err != nil {
		t.Fatal(err)
	}
	p := []byte("<html><link href='css/base.css'><script src='app.js'></script></html>")
	items := []codec.Sample{
		sample(nil, 3, 10, 3), sample([]byte("x"), 1, 12, 0), sample(codec.Pattern(1272, 255), 1, 10, 1),
		sample(bytes.Repeat(p, 7001), 15, 12, 3), sample(codec.Pattern(2401, 7), 7, 16, 1),
		sample(certs[:5028], 2, 14, 3), sample(bytes.Repeat([]byte{'Z'}, 130217), 1, 16, 0),
		sample(append(codec.Pattern(3842, 31), bytes.Repeat(p, 39)...), 19, 10, 3),
		sample(bytes.Repeat(p, 4002), 3, 21, 2),
	}
	encoded := codec.Encode(t, ref, items, "testdata/streams.bin")
	var trials []codec.Trial
	add := func(src []byte, chunk, space int) {
		trials = append(trials, codec.Trial{Src: src, Win: 23, Chunk: chunk, Space: space})
	}
	for i, s := range items {
		src := encoded[i]
		checkFrame(t, s, src)
		for _, pair := range [][2]int{{1, 113}, {2, 71}, {5, 37}, {12, 203}, {61, 435}, {65536, 2156}, {999999, 524288}} {
			add(src, pair[0], pair[1])
			add(append(src, 0xff, 0x04, 0), pair[0], pair[1])
		}
		for j := 0; j < len(src); j += len(src)/32 + 1 {
			a := bytes.Clone(src)
			a[j] ^= 1 << (j % 8)
			add(src[:j], 13, 1731)
			add(a, 5, 1731)
			add(a, 999999, 524288)
		}
	}
	for i := 0; i < 256; i++ {
		add(append([]byte{0x28, 0xb5, 0x2f, 0xfd, byte(i)}, codec.Pattern(i%28, 255)...), i%13+1, 721)
		add(append([]byte{0x50 + byte(i&15), 0x2a, 0x4d, 0x18, byte(i), 0, 0, 0}, codec.Pattern(i, 255)...), i%11+1, 1)
	}
	if sum := codec.Compare(t, ref, trials, newTester); sum != "f4a37e629fe8d8ce499c355248a90ccf903296dfb45d2b5dafa5f508a173c00f" {
		t.Fatal(sum)
	}
}

func TestDecompressFrameInPlace(t *testing.T) {
	// The six-byte frame header and three-byte block header put the
	// source at offset 9. A 16-byte output fits with seven bytes to spare
	// before the frame. Only a raw block may overlap the block body.
	want := bytes.Repeat([]byte{'A'}, 16)
	for _, block := range [][]byte{
		append([]byte{129, 0, 0}, want...), // raw
		{131, 0, 0, 'A'},                   // RLE
		{29, 0, 0, 129, 'A', 0},            // compressed, RLE literals
	} {
		frame := append([]byte{0x28, 0xb5, 0x2f, 0xfd, 0x20, 16}, block...)
		for _, offset := range []int{0, 6, 7, 16} {
			buf := make([]byte, 16+len(frame))
			src := buf[offset : offset+len(frame) : offset+len(frame)]
			copy(src, frame)
			dst := buf[:16:16]
			d := newDStream(23)
			d.decompressBegin()
			d.checkContinuity(dst, 0)
			n := d.decompressFrame(dst, &src)
			if block[0] != 129 && offset < 7 {
				if n != errDstSizeTooSmall || len(src) != len(frame) {
					t.Fatalf("block=%x offset=%d result=%d remaining=%d", block, offset, n, len(src))
				}
			} else if n != len(dst) || len(src) != 0 || !bytes.Equal(dst, want) {
				t.Fatalf("block=%x offset=%d result=%d remaining=%d output=%x", block, offset, n, len(src), dst)
			}
		}
	}
}

func TestSplitHuffmanLiterals(t *testing.T) {
	// Four one-bit streams. Only 32 literals remain in dst after moving
	// the 64 KiB tail to litExtraBuffer. The second block reuses the table.
	const litSize = litBufferExtraSize + 32
	const streamBytes = litSize/32 + 1
	src := []byte{0x28, 0xb5, 0x2f, 0xfd, 0, (17 - 10) << 3}
	var want []byte
	for _, typ := range []symbolEncodingType{setCompressed, setRepeat} {
		header := len(src)
		src = append(src, make([]byte, blockHeaderSize+5)...)
		if typ == setCompressed {
			src = append(src, 128, 0x10)
		}
		for i := 0; i < 3; i++ {
			src = le.AppendUint16(src, streamBytes)
		}
		for i := 0; i < 4; i++ {
			symbol := (byte(typ) + byte(i)) & 1
			src = append(src, bytes.Repeat([]byte{0xff * symbol}, streamBytes-1)...)
			src = append(src, 1)
			want = append(want, bytes.Repeat([]byte{symbol}, litSize/4)...)
		}
		hufSize := len(src) - header - blockHeaderSize - 5
		src = append(src, 0) // No sequences.
		block := uint32(len(src)-header-blockHeaderSize)<<3 | uint32(btCompressed)<<1
		if typ == setRepeat {
			block |= 1
		}
		lh := uint64(hufSize)<<22 | litSize<<4 | 3<<2 | uint64(typ)
		le.PutUint64(src[header:], uint64(block)|lh<<24)
	}
	dst := make([]byte, len(want))
	d := newDStream(23)
	if n := d.decompressMultiFrame(dst, src); n != len(dst) || !bytes.Equal(dst, want) {
		t.Fatalf("split literals returned %d", n)
	}
	trials := []codec.Trial{
		{Src: src, Win: 23, Chunk: 13, Space: 257},
		{Src: src, Win: 23, Chunk: len(src), Space: len(dst)},
	}
	if sum := codec.Compare(t, os.Getenv("ZSTD_REFERENCE"), trials, newTester); sum != "533eefea9c01c0fc66d35a694d3e1b58a9af114786a63e70236524a82399162a" {
		t.Fatal(sum)
	}
}

func TestRingBufferLongSequences(t *testing.T) {
	// At Chromium's 8 MiB window, 128 RLE blocks put 16 MiB behind
	// the next block after one wrap of the decompression buffer.
	src := []byte{0x28, 0xb5, 0x2f, 0xfd, 0, (23 - 10) << 3}
	put24 := func(v int) { src = append(src, byte(v), byte(v>>8), byte(v>>16)) }
	for i := 0; i < 128; i++ {
		put24((128<<10)<<3 | 2)
		src = append(src, byte(i))
	}
	// Align the third block's first match across the history boundary.
	// Two bytes come from run 65 and one from the new prefix (run 66).
	// Seven bytes account for LL=2, distance 8 MiB-3 and two old bytes.
	const firstTwo = 2*(64<<10+16*3) + 3 + 19
	put24((256<<10-firstTwo-7)<<3 | 2)
	src = append(src, 128)

	// Cross the split literal boundary during the main loop, during
	// the drain of eight saved sequences, then after the last sequence.
	// All 16 sequences use RLE tables for LL=2, OF=23 (distance 8 MiB-3)
	// and ML=3. The stream has 16*23 zero offset bits and an end marker.
	const size = 4 + 5 + 16*23/8 + 1
	for _, head := range []int{3, 19, 33} {
		put24(size<<3 | 4)
		put24((64<<10+head)<<4 | 13)
		src = append(src, 'L', 16, 0x54, 2, 23, 0)
		src = append(src, make([]byte, 16*23/8)...)
		src = append(src, 1)
	}
	src[len(src)-size-3] |= 1 // Last_Block
	trials := []codec.Trial{{Src: src, Win: 23, Chunk: 13, Space: 1 << 17}}
	if sum := codec.Compare(t, os.Getenv("ZSTD_REFERENCE"), trials, newTester); sum != "c40e8062024707499eae74f6a6d624492d8705b020c1d4112363613ddd3d1558" {
		t.Fatal(sum)
	}
}

func TestExtendedReference(t *testing.T) {
	ref := os.Getenv("ZSTD_REFERENCE")
	if ref == "" {
		t.Skip("ZSTD_REFERENCE not set")
	}
	certs, err := os.ReadFile("../net/cert/chrome_root_store.bin")
	if err != nil {
		t.Fatal(err)
	}
	for _, win := range []int{10, 14, 18, 23} {
		for _, level := range []int{-1, 1, 3, 6, 12, 19} {
			var trials []codec.Trial
			src := append(bytes.Clone(certs), codec.Pattern(151200, 31)...)
			items := []codec.Sample{
				sample(append(src, src...), level, win, 1), sample(src, level, win, 3),
				sample(codec.Pattern(224920, 127), level, win, 2),
			}
			for i, b := range codec.Encode(t, ref, items, "") {
				checkFrame(t, items[i], b)
				for _, step := range []int{11, 257, 16384, 1048576} {
					trials = append(trials, codec.Trial{Src: b, Win: 23, Chunk: step, Space: step + 171})
				}
			}
			codec.Compare(t, ref, trials, newTester)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte{0x28, 0xb5, 0x2f, 0xfd, 0x20, 0, 1, 0, 0}, byte(2))
	f.Add([]byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0x68, 0x15, 0, 0, 0, 0}, byte(255))
	f.Fuzz(func(t *testing.T, src []byte, step byte) {
		if len(src) > 30000 {
			return
		}
		s := newDStream(18)
		var out [433]byte
		for i := 0; i < 2000; i++ {
			end := int(step) + 1
			if end > len(src) {
				end = len(src)
			}
			n, w, r := s.DecompressStream(src[:end], out[:])
			if n < 0 || n > end || w < 0 || w > len(out) {
				t.Fatal(n, w)
			}
			src = src[n:]
			if r <= 0 || n == 0 && w == 0 {
				return
			}
		}
	})
}

func TestBufferedFrameCompletion(t *testing.T) {
	// A last raw block with three output bytes. ZSTD_decompressStream
	// retains one input byte while any output still needs flushing.
	src := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x20, 3, 25, 0, 0, 'a', 'b', 'c'}
	d := newDStream(23)
	var dst [3]byte
	if n, w, r := d.DecompressStream(src, dst[:1]); n != 11 || w != 1 || r != 1 {
		t.Fatalf("first step %d %d %d", n, w, r)
	}
	if n, w, r := d.DecompressStream(nil, dst[1:]); n != 0 || w != 2 || r != 1 || string(dst[:]) != "abc" {
		t.Fatalf("flush %d %d %d %q", n, w, r, dst)
	}
	if n, w, r := d.DecompressStream(src[11:], dst[:]); n != 1 || w != 0 || r != 0 {
		t.Fatalf("last byte %d %d %d", n, w, r)
	}
	for _, tc := range []struct {
		first, cap, hint, err int
	}{
		{12, 0, 1, errNoForwardProgressDestFull},
		{9, 3, 3, errNoForwardProgressInputEmpty},
	} {
		d := newDStream(23)
		n, w, r := d.DecompressStream(src[:tc.first], dst[:tc.cap])
		if w != 0 || r != tc.hint {
			t.Fatal(n, w, r)
		}
		pending := src[n:tc.first]
		for i := 1; i <= 16; i++ {
			want := tc.hint
			if i == 16 {
				want = tc.err
			}
			if n, w, r := d.DecompressStream(pending, dst[:tc.cap]); n != 0 || w != 0 || r != want {
				t.Fatalf("step=%d cap=%d got=(%d %d %d) want=%d", i, tc.cap, n, w, r, want)
			}
		}
	}
}

func TestStreamBufferResize(t *testing.T) {
	// Unknown frame content size forces the buffered path even when
	// the complete raw block fits in the caller's output.
	d := newDStream(23)
	run := func(windowLog, wantLog, duration int) {
		t.Helper()
		src := []byte{0x28, 0xb5, 0x2f, 0xfd, 0, byte(windowLog-10) << 3, 9, 0, 0, 'x'}
		var dst [1]byte
		if n, w, hint := d.DecompressStream(src, dst[:]); n != len(src) || w != 1 || dst[0] != 'x' || hint != 0 {
			t.Fatalf("window=%d got (%d, %d, %d) output=%q", windowLog, n, w, hint, dst)
		}
		// Both windows are smaller than ZSTD_BLOCKSIZE_MAX.
		block := 1 << wantLog
		if len(d.inBuff) != block || len(d.outBuff) != 3*block+64 || d.oversizedDuration != duration {
			t.Fatalf("window=%d input=%d output=%d duration=%d", windowLog, len(d.inBuff), len(d.outBuff), d.oversizedDuration)
		}
	}
	run(10, 10, 0)
	run(14, 14, 0)
	run(10, 14, 1)
	run(14, 14, 0)
	for i := 1; i < 128; i++ {
		run(10, 14, i)
	}
	run(10, 10, 128)
	run(10, 10, 0)
}

func TestDecodeErrorOrder(t *testing.T) {
	// BIT_initDStream distinguishes a missing end mark in a short
	// stream from the same error in a full 64-bit accumulator.
	for _, tc := range []struct{ n, want int }{
		{0, errSrcSizeWrong}, {1, errCorruption}, {7, errCorruption}, {8, errGeneric}, {9, errGeneric},
	} {
		var s bitDStream
		if got := s.init(make([]byte, tc.n)); got != tc.want {
			t.Fatalf("size=%d status=%d want=%d", tc.n, got, tc.want)
		}
	}
	// A content size mismatch is reported before a bad checksum.
	src := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x24, 3, 25, 0, 0, 'a', 'b', 'c', 0, 0, 0, 0}
	for _, want := range []int{errChecksumWrong, errCorruption} {
		var dst [6]byte
		if n, w, r := newDStream(23).DecompressStream(src, dst[:]); n != 0 || w != 0 || r != want {
			t.Fatalf("contentSize=%d got=(%d %d %d) want=%d", src[5], n, w, r, want)
		}
		src[5]++
	}
}

func FuzzBlock(f *testing.F) {
	samples, err := os.ReadFile("testdata/streams.bin")
	if err != nil {
		f.Fatal(err)
	}
	for len(samples) > 0 {
		n := int(le.Uint32(samples))
		data := samples[4 : 4+n]
		samples = samples[4+n:]
		data = data[frameHeaderSizeInternal(data):]
		for i := 0; i < 4; i++ {
			var bp blockProperties
			cSize := getCBlockSize(data, &bp)
			data = data[3:]
			if bp.blockType == btCompressed {
				f.Add(data[:cSize], uint16(0xffff))
			}
			data = data[cSize:]
			if bp.lastBlock != 0 {
				break
			}
		}
	}
	f.Fuzz(func(t *testing.T, src []byte, size uint16) {
		if len(src) > 20000 {
			return
		}
		var d DStream
		d.decompressBegin()
		d.fParams.blockSizeMax = blockSizeMax
		dst := make([]byte, 2*int(size)+2)
		if n := d.decompressBlockInternal(dst, 0, src, true); n > len(dst) {
			t.Fatal("block too large")
		}
	})
}
