package zlib

import (
	"bytes"
	"os"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/testutil/codec"
)

type tester struct {
	s     *Stream
	codes [3]int
}

func newInflateStream(win int) *Stream {
	s := new(Stream)
	if s.Init2(win) != OK {
		panic("invalid test window")
	}
	return s
}

func newStream(win int) codec.Stream { return &tester{s: newInflateStream(win)} }
func (t *tester) Step(src, dst []byte) (int, int, bool, []int) {
	n, w, r := t.s.Inflate(src, dst)
	t.codes = [3]int{r, t.s.dataType, int(t.s.adler)}
	return n, w, r != OK, t.codes[:]
}
func sample(data []byte, level, win, strategy int) codec.Sample {
	return codec.Sample{Data: data, Level: level, Window: win, Flags: strategy}
}
func checkInflation(t *testing.T, s codec.Sample, src []byte) {
	t.Helper()
	d := newInflateStream(s.Window)
	dst := make([]byte, len(s.Data))
	n, w, r := d.Inflate(src, dst)
	if n != len(src) || w != len(dst) || r != StreamEnd || !bytes.Equal(dst, s.Data) {
		t.Fatalf("level=%d wbits=%d strategy=%d used=%d/%d written=%d/%d return=%d msg=%s", s.Level, s.Window, s.Flags, n, len(src), w, len(dst), r, d.msg)
	}
	if d.Reset() != OK {
		t.Fatal("reset")
	}
	n, w, r = d.Inflate(src, dst)
	if n != len(src) || w != len(dst) || r != StreamEnd || !bytes.Equal(dst, s.Data) {
		t.Fatal("reset output")
	}
}
func TestInflate(t *testing.T) {
	ref := os.Getenv("ZLIB_REFERENCE")
	p := []byte("<html><link href='css/base.css'><script src='app.js'></script></html>")
	certs, err := os.ReadFile("../net/cert/chrome_root_store.bin")
	if err != nil {
		t.Fatal(err)
	}
	items := []codec.Sample{
		sample(nil, 6, 15, 0), sample([]byte{0}, 0, -15, 0), sample(codec.Pattern(1611, 255), 0, 15, 0),
		sample(bytes.Repeat(p, 1103), 7, -15, 0), sample(codec.Pattern(4000, 3), 2, 12, 0),
		sample(certs[:3713], 9, 15, 0), sample(certs[:1502], 1, -11, 4), sample(bytes.Repeat(p, 1012), 1, 15, 4),
		sample(bytes.Repeat([]byte{3}, 65540), 6, -9, 3), sample(codec.Pattern(1064, 31), 5, 14, 2),
	}
	encoded := codec.Encode(t, ref, items, "testdata/streams.bin")
	var trials []codec.Trial
	add := func(src []byte, win, chunk, space int) {
		trials = append(trials, codec.Trial{Src: src, Win: win, Chunk: chunk, Space: space})
	}
	for i, s := range items {
		src := encoded[i]
		checkInflation(t, s, src)
		for _, pair := range [][2]int{{1, 43}, {4, 259}, {5, 257}, {6, 258}, {13, 411}, {65536, 193}, {65536, 65536}} {
			add(src, s.Window, pair[0], pair[1])
			add(append(src, 0xff, 0xff), s.Window, pair[0], pair[1])
		}
		for j := 0; j < len(src); j += len(src)/35 + 1 {
			a := bytes.Clone(src)
			a[j] ^= byte(1 << (j % 8))
			add(src[:j], s.Window, 31, 411)
			add(a, s.Window, 99999, 3221)
			add(a, s.Window, 3, 911)
		}
	}
	for i := 0; i < 256; i++ {
		add(append([]byte{byte(i)}, codec.Pattern(i%49, 127)...), -15, 5+i%6, 202)
	}
	add([]byte{0x78, 0x20, 1, 2, 3, 4}, 15, 3, 7)
	add([]byte{0x78, 0x9c, 3, 0, 0, 0, 0, 1}, 15, 2, 0)
	if sum := codec.Compare(t, ref, trials, newStream); sum != "095c57a6ebb647390bf45473a2fb5d2375fc6530ea5b99d83e0249584552c263" {
		t.Fatal(sum)
	}
}

func TestInflateResetAndState(t *testing.T) {
	// The dictionary branch exits via RESTORE before inf_leave.
	stream := new(Stream)
	if stream.Init() != OK || stream.state.wbits != MaxWBits {
		t.Fatal("default window")
	}
	src := []byte{0x78, 0x20, 1, 2, 3, 4}
	n, w, status := stream.Inflate(src, make([]byte, 1))
	if n != len(src) || w != 0 || status != NeedDict || stream.adler != 0x01020304 || stream.totalIn != 0 {
		t.Fatalf("dictionary used=%d written=%d status=%d adler=%x in=%d", n, w, status, stream.adler, stream.totalIn)
	}
	if stream.Reset() != OK || stream.adler != 1 || stream.state.mode != head || stream.state.bits != 0 {
		t.Fatal("reset after dictionary")
	}
	// A shallow copy still points at the original stream and code tables.
	// inflateStateCheck rejects it before consuming input or resetting either.
	copied := *stream
	var failed Stream
	if failed.Init2(-MaxWBits-1) != StreamError || (*Stream)(nil).Init() != StreamError {
		t.Fatal("init accepted invalid arguments")
	}
	for _, invalid := range []*Stream{nil, {}, &copied, &failed} {
		if n, w, status := invalid.Inflate(src, make([]byte, 1)); n != 0 || w != 0 || status != StreamError {
			t.Fatal("inflate accepted invalid state", n, w, status)
		}
		if invalid.reset2(15) != StreamError || invalid.resetKeep() != StreamError || invalid.Reset() != StreamError {
			t.Fatal("reset accepted invalid state")
		}
	}
}

func TestInflateOutputAndTrailerBoundaries(t *testing.T) {
	// A single fixed-code literal 'A', then an Adler-32 trailer. The
	// sequence follows inflate(Z_NO_FLUSH) through LIT, LEN and CHECK.
	src := []byte{0x78, 0x9c, 0x73, 0x04, 0, 0, 0x42, 0, 0x42}
	s := newInflateStream(15)
	var dst [1]byte
	pos, sent := 0, 0
	for i, step := range []struct {
		in, out, used, written, status int
		mode                           mode
		dataType                       int
	}{
		{9, -1, 0, 0, StreamError, head, 0}, // Z_NULL next_out
		{9, 0, 4, 0, OK, literal, 69},       // non-null, zero avail_out
		{0, 0, 0, 0, BufError, literal, 69},
		{0, 1, 0, 1, OK, lengthCode, 69}, // emit pending literal
		{1, 0, 1, 0, OK, check, 64},
		{3, 1, 3, 0, OK, check, 88},
		{1, 1, 1, 0, StreamEnd, done, 64},
		{0, -1, 0, 0, StreamError, done, 64},
		{0, 1, 0, 0, StreamEnd, done, 64},
	} {
		var input, output []byte
		if step.in != 0 {
			input = src[pos : pos+step.in]
		}
		if step.out >= 0 {
			output = dst[:step.out]
		}
		n, w, r := s.Inflate(input, output)
		pos += n
		sent += w
		if n != step.used || w != step.written || r != step.status || s.state.mode != step.mode || s.dataType != step.dataType ||
			s.totalIn != uint64(pos) || s.totalOut != uint64(sent) {
			t.Fatalf("step %d: used=%d written=%d status=%d mode=%d data_type=%d totals=%d/%d", i, n, w, r, s.state.mode, s.dataType, s.totalIn, s.totalOut)
		}
	}
	if dst[0] != 'A' || s.adler != 0x00420042 || s.state.whave != 1 {
		t.Fatal("literal, checksum or window", dst, s.adler, s.state.whave)
	}
}

func TestInflateFastChunkErrors(t *testing.T) {
	// One byte is consumed by TYPEDO. Only the final pair enters the
	// fast decoder, which must return whole bytes prefetched by REFILL.
	var trials []codec.Trial
	for _, tc := range []struct {
		prefix     [2]byte
		bits, back int
		msg        string
	}{
		{[2]byte{0x03, 0x02}, 1, 12, "invalid distance too far back"},
		{[2]byte{0x03, 0x3e}, 1, 12, "invalid distance code"},
		{[2]byte{0x1b, 0x03}, 5, 8, "invalid literal/length code"},
	} {
		src := append(tc.prefix[:], bytes.Repeat([]byte{0xa5}, 14)...)
		for _, size := range []struct{ chunk, space, back int }{
			{15, 260, tc.back}, {16, 259, tc.back}, {16, 260, -1},
		} {
			trials = append(trials, codec.Trial{Src: src, Win: -15, Chunk: size.chunk, Space: size.space})
			s := newInflateStream(-15)
			n, w, r := s.Inflate(src[:size.chunk], make([]byte, size.space))
			if n != 2 || w != 0 || r != DataError || s.state.mode != bad || s.msg != tc.msg || s.state.bits != tc.bits || s.state.hold != 0 || s.state.back != size.back {
				t.Fatalf("%x %v: used=%d written=%d status=%d mode=%d msg=%q bits=%d hold=%x back=%d", tc.prefix, size, n, w, r, s.state.mode, s.msg, s.state.bits, s.state.hold, s.state.back)
			}
		}
	}
	if sum := codec.Compare(t, os.Getenv("ZLIB_REFERENCE"), trials, newStream); sum != "e0d55aaead633ded2f40a66db1b33e906b2e76c1d48fefb5e0db45c6d613989e" {
		t.Fatal(sum)
	}
}

func TestAdler32Blocks(t *testing.T) {
	// adler32_z vectors with both sums starting at BASE-1.
	const start = 0xfff0fff0
	buf := bytes.Repeat([]byte{0xff}, 2*nmax+1)
	if adler32Z(start, nil) != 1 || adler32Z(start, buf[:0]) != start {
		t.Fatal("nil and empty buffers must remain distinct")
	}
	for _, tc := range []struct {
		n    int
		want uint32
	}{
		{1, 0x00fd00fe}, {15, 0x77780ef0}, {16, 0x87670fef}, {17, 0x985510ee},
		{nmax - 1, 0x2aa49a8b}, {nmax, 0xc62e9b8a}, {nmax + 1, 0x62c69c89},
		{2 * nmax, 0xa8ae3724}, {2*nmax + 1, 0xe0d13823},
	} {
		if got := adler32Z(start, buf[:tc.n]); got != tc.want {
			t.Fatalf("n=%d got %08x want %08x", tc.n, got, tc.want)
		}
	}
}

func TestExtendedReference(t *testing.T) {
	ref := os.Getenv("ZLIB_REFERENCE")
	if ref == "" {
		t.Skip("ZLIB_REFERENCE not set")
	}
	certs, err := os.ReadFile("../net/cert/chrome_root_store.bin")
	if err != nil {
		t.Fatal(err)
	}
	for _, win := range []int{-15, -12, 9, 13, 15} {
		for i := 0; i < 5; i++ {
			var trials []codec.Trial
			data := append(bytes.Clone(certs[:51200]), codec.Pattern(28160, byteMask(i))...)
			data = append(data, data[35000:]...)
			items := []codec.Sample{sample(data, 1, win, i), sample(data, 6, win, i), sample(data, 9, win, i)}
			for j, b := range codec.Encode(t, ref, items, "") {
				checkInflation(t, items[j], b)
				for _, n := range []int{7, 14, 15, 16, 28, 8192, 131072} {
					trials = append(trials, codec.Trial{Src: b, Win: win, Chunk: n, Space: n + 253})
					if n == fastMinInput {
						for _, m := range []int{fastMinOutput - 1, fastMinOutput, fastMinOutput + 1} {
							trials = append(trials, codec.Trial{Src: b, Win: win, Chunk: n, Space: m})
						}
					}
				}
			}
			codec.Compare(t, ref, trials, newStream)
		}
	}
}
func byteMask(n int) int { return (1 << (n + 4)) - 1 }
func FuzzInflate(f *testing.F) {
	f.Add([]byte{0x78, 0x9c, 3, 0, 0, 0, 0, 1}, true, byte(2))
	f.Add([]byte{0xed, 0xc1, 1, 0, 0, 0, 0, 0, 0x90}, false, byte(233))
	f.Fuzz(func(t *testing.T, src []byte, wrapped bool, step byte) {
		win := -15
		if wrapped {
			win = 15
		}
		d := newInflateStream(win)
		var out [433]byte
		for i := 0; i < 2000; i++ {
			end := int(step) + 1
			if end > len(src) {
				end = len(src)
			}
			n, w, r := d.Inflate(src[:end], out[:])
			if n < 0 || n > end || w < 0 || w > len(out) {
				t.Fatal(n, w)
			}
			src = src[n:]
			if r != OK {
				return
			}
			if n == 0 && w == 0 {
				t.Fatal("no progress")
			}
		}
	})
}
