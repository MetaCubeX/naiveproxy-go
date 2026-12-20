package filter

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil/codec"
)

type testFilter struct {
	d    decoder
	code [1]int
}

func newTestFilter(typ int) codec.Stream {
	f := CreateDecodingSourceStream(&chunkReader{}, []SourceStreamType{SourceStreamType(typ)}).(*filterSourceStream)
	return &testFilter{d: f.decoder}
}
func (f *testFilter) Step(src, dst []byte) (int, int, bool, []int) {
	used, n, err := f.d.filterData(dst, src, len(src) == 0)
	if err != nil {
		f.code[0] = int(err.(base.NetError))
	}
	return used, n, err != nil, f.code[:]
}

var body = bytes.Repeat([]byte("<html><head><link rel='stylesheet' href='/site.css'><script src='scripts/site.js'></script></head><body>Hello world</body></html>"), 78)

func fixtures(t *testing.T) [][]byte {
	t.Helper()
	var samples []codec.Sample
	for _, win := range []int{31, 15, -15} {
		samples = append(samples, codec.Sample{Data: body, Level: 6, Window: win})
	}
	result := codec.Encode(t, os.Getenv("ZLIB_REFERENCE"), samples, "testdata/deflate.bin")
	zs := codec.Encode(t, os.Getenv("ZSTD_REFERENCE"), []codec.Sample{{Data: body, Level: 3, Window: 15, Flags: 3}}, "testdata/zstd.bin")
	br := codec.Encode(t, os.Getenv("BROTLI_REFERENCE"), []codec.Sample{{Data: body, Level: 5, Window: 18, Flags: 1}, {Data: result[0], Level: 3, Window: 12}}, "testdata/brotli.bin")
	return append(result, zs[0], br[0], br[1])
}

func gzipFields(b []byte, flags byte) []byte {
	result := bytes.Clone(b[:10])
	result[3] = flags
	if flags&4 != 0 {
		result = append(result, 3, 0, 11, 22, 33)
	}
	if flags&8 != 0 {
		result = append(result, "abc.txt\x00"...)
	}
	if flags&16 != 0 {
		result = append(result, "a comment\x00"...)
	}
	if flags&2 != 0 {
		result = append(result, 0x20, 0x10)
	}
	return append(result, b[10:]...)
}
func TestFilters(t *testing.T) {
	inputs := fixtures(t)
	var trials []codec.Trial
	add := func(src []byte, typ SourceStreamType, chunk, space int) {
		trials = append(trials, codec.Trial{Src: src, Win: int(typ), Chunk: chunk, Space: space})
	}
	for i, typ := range []SourceStreamType{Gzip, Deflate, Deflate, Zstd, Brotli} {
		src := inputs[i]
		for _, pair := range [][2]int{{1, 53}, {2, 16}, {3, 997}, {5, 80}, {19, 13}, {211, 321}, {65536, 65536}} {
			add(src, typ, pair[0], pair[1])
			add(append(src, 't', 'a', 'i', 'l'), typ, pair[0], pair[1])
			add(append(src, src...), typ, pair[0], pair[1])
		}
		for j := 0; j < len(src); j += len(src)/39 + 1 {
			a := bytes.Clone(src)
			a[j] ^= 1 << (j & 7)
			add(a, typ, 7, 512)
			add(src[:j], typ, 19, 121)
		}
	}
	for i := 0; i < 256; i++ {
		add(gzipFields(inputs[0], byte(i)), Gzip, 1+i%18, 222)
	}
	add([]byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0x70}, Zstd, 99, 32)
	if sum := codec.Compare(t, os.Getenv("FILTER_REFERENCE"), trials, newTestFilter); sum != "fd034e34badceff9f1d8ed0cb52dd50f17aa0b2096dd1b06e43f263693302015" {
		t.Fatal(sum)
	}
}

type chunkReader struct {
	b     []byte
	chunk int
	err   error
}

func (r *chunkReader) ReadData(dst []byte, _ func(int, error)) (int, error) {
	if len(dst) > r.chunk {
		dst = dst[:r.chunk]
	}
	n := copy(dst, r.b)
	r.b = r.b[n:]
	if n == 0 {
		return 0, r.err
	}
	return n, nil
}

type streamReader struct{ SourceStream }

func (r streamReader) Read(dest []byte) (int, error) {
	n, err := r.ReadData(dest, nil)
	if n == 0 && err == nil {
		return 0, io.EOF
	}
	return n, err
}

type encodingHeaders []string

func (h encodingHeaders) EnumerateHeader(iter *int, name string) (string, bool) {
	if name != "Content-Encoding" || *iter >= len(h) {
		return "", false
	}
	value := h[*iter]
	*iter++
	return value, true
}

func TestDecodingSource(t *testing.T) {
	inputs := fixtures(t)
	for i, types := range []encodingHeaders{{"GZip"}, {"deflate"}, {"Deflate"}, {"Zstd"}, {"BR"}, {"x-gzip", "br"}} {
		for _, step := range []int{1, 2, 30, 65536} {
			src := &chunkReader{inputs[i], step, nil}
			r := CreateDecodingSourceStream(src, GetContentEncodingTypes(types))
			out, err := io.ReadAll(streamReader{r})
			if err != nil || !bytes.Equal(out, body) {
				t.Fatalf("%v step=%d length=%d error=%v", types, step, len(out), err)
			}
		}
	}
	for _, types := range []encodingHeaders{{"identity"}, {"br", ""}, {"gzip", "snappy"}, {"br, gzip"}} {
		if len(GetContentEncodingTypes(types)) != 0 {
			t.Fatal(types)
		}
	}
	src := &chunkReader{inputs[0], 999, io.ErrUnexpectedEOF}
	dst, err := io.ReadAll(streamReader{CreateDecodingSourceStream(src, []SourceStreamType{Gzip})})
	if !errors.Is(err, io.ErrUnexpectedEOF) || !bytes.Equal(body, dst) {
		t.Fatal("upstream error lost", err)
	}
}
