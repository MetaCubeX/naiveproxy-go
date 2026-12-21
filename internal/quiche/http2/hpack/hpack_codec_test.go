package hpack

import (
	"bytes"
	"encoding/hex"
	"math"
	"math/rand"
	"strconv"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/quiche/internal/reference"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

type recordListener struct {
	out     *reference.Buffer
	headers common.Headers
}

func (l *recordListener) OnHeaderListStart() { l.out.U8('B'); l.headers = nil }
func (l *recordListener) OnHeader(name, value string) {
	l.out.U8('H')
	l.out.StringField(name)
	l.out.StringField(value)
	l.headers = append(l.headers, common.Header{Name: name, Value: value})
}
func (l *recordListener) OnHeaderListEnd()                 { l.out.U8('E') }
func (l *recordListener) OnHeaderErrorDetected(msg string) { l.out.U8('!'); l.out.StringField(msg) }

func TestEncoderatorUsesOneTablePolicyPerNext(t *testing.T) {
	// Encoderator::Next takes a snapshot before the first listener callback.
	// The next invocation sees the changed setting.
	e := NewHpackEncoder()
	e.SetHeaderListener(func(string, string) { e.DisableCompression() })
	enc := e.EncodeRepresentations(common.Headers{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/"},
		{Name: ":scheme", Value: "https"},
	})
	if got := enc.Next(1); !bytes.Equal(got, []byte{0x82}) || !enc.HasNext() {
		t.Fatalf("first fragment %x, more = %t", got, enc.HasNext())
	}
	want := []byte("\x84\x00\x07:scheme\x05https")
	if got := enc.Next(128); !bytes.Equal(got, want) || enc.HasNext() {
		t.Fatalf("last fragment %x, want %x, more = %t", got, want, enc.HasNext())
	}
}

func TestVarintsAndHuffmanReference(t *testing.T) {
	var c reference.Comparison
	in, out := &c.Input, &c.Output
	r := rand.New(rand.NewSource(89711))
	readInt := func(prefix byte, b []byte) {
		c.Op('v')
		in.U8(prefix)
		in.Data(b)
		var d HpackVarintDecoder
		db := decoder.New(b)
		status := d.Start(db.DecodeUInt8(), prefix, &db)
		out.U8(byte(status))
		out.U32(uint32(db.Offset()))
		if status == DecodeDone {
			out.U64(d.Value())
		}
	}
	for prefix := byte(3); prefix <= 8; prefix++ {
		mask := byte(1<<prefix - 1)
		values := []uint64{0, 1, uint64(mask) - 1, uint64(mask), uint64(mask) + 1, 127, 128, 254, 255, 256, 16383, 16384, math.MaxUint32, math.MaxUint64, math.MaxUint64 - 1}
		for i := 0; i < 400; i++ {
			values = append(values, r.Uint64()>>uint(i%64))
		}
		for i, v := range values {
			high := byte(r.Uint32()) &^ mask
			c.Op('V')
			in.U8(high)
			in.U8(prefix)
			in.U64(v)
			var encoded []byte
			EncodeVarint(high, prefix, v, &encoded)
			out.Data(encoded)
			readInt(prefix, encoded)
			if i < 20 && len(encoded) > 1 {
				readInt(prefix, encoded[:len(encoded)-1])
			}
			var d HpackVarintDecoder
			frag := decoder.New(nil)
			status := d.Start(encoded[0], prefix, &frag)
			for _, x := range encoded[1:] {
				if status != DecodeInProgress {
					t.Fatal("premature end of varint")
				}
				frag = decoder.New([]byte{x})
				status = d.Resume(&frag)
			}
			if status != DecodeDone || d.Value() != v {
				t.Fatalf("varint roundtrip %d", v)
			}
		}
		for last := 0; last < 256; last++ {
			b := append(bytes.Repeat([]byte{0xff}, 10), byte(last))
			readInt(prefix, b)
			for j := 1; j < 10; j++ {
				b[j] = 0x80
			}
			readInt(prefix, b)
		}
	}
	readHuffman := func(data []byte, chunk int) ([]byte, bool) {
		c.Op('h')
		in.U32(uint32(chunk))
		in.Data(data)
		var d HpackHuffmanDecoder
		var result []byte
		ok := true
		for len(data) > 0 && ok {
			n := chunk
			if n > len(data) {
				n = len(data)
			}
			ok = d.Decode(data[:n], &result)
			data = data[n:]
		}
		end := d.InputProperlyTerminated()
		out.Bool(ok)
		out.Bool(end)
		out.Data(result)
		return result, ok && end
	}
	for i := 0; i < 256; i++ {
		readHuffman([]byte{byte(i)}, 1)
		readHuffman([]byte{0xff, 0xff, 0xff, byte(i)}, 2)
	}
	for i := 0; i < 360; i++ {
		data := make([]byte, i)
		r.Read(data)
		if i == 256 {
			for j := range data {
				data[j] = byte(j)
			}
		}
		c.Op('H')
		in.Data(data)
		var encoded []byte
		HuffmanEncode(string(data), HuffmanSize(string(data)), &encoded)
		out.Data(encoded)
		for _, chunk := range []int{1, 7, 4096} {
			decoded, ok := readHuffman(encoded, chunk)
			if !ok || !bytes.Equal(data, decoded) {
				t.Fatalf("Huffman roundtrip: i=%d chunk=%d encoded=%x", i, chunk, encoded)
			}
		}
		readHuffman(data, 5)
		if len(encoded) > 0 {
			encoded[len(encoded)-1] ^= 1
			readHuffman(encoded, 32)
		}
	}
	c.Check(t, "QUICHE_HPACK_REFERENCE", "c252af1668040efe20cfa822feac8cc5513cdacd13a2df73c7b894cdf456995f")
}
func TestHpackCodecReference(t *testing.T) {
	var c reference.Comparison
	in, out := &c.Input, &c.Output
	r := rand.New(rand.NewSource(86255))
	var e *HpackEncoder
	var d *HpackDecoder
	listener := recordListener{out: out}
	reset := func(limit uint32) {
		c.Op('R')
		in.U32(limit)
		e = NewHpackEncoder()
		d = NewHpackDecoder(&listener, uint64(limit))
	}
	setting := func(size uint32) {
		c.Op('S')
		in.U32(size)
		e.ApplyHeaderTableSizeSetting(uint64(size))
		c.Op('s')
		in.U32(size)
		d.ApplyHeaderTableSizeSetting(size)
	}
	encode := func(headers common.Headers, chunk int) []byte {
		c.Op('E')
		in.U32(uint32(chunk))
		in.U32(uint32(len(headers)))
		for _, h := range headers {
			in.StringField(h.Name)
			in.StringField(h.Value)
		}
		block := headerblock.New(headers)
		var data []byte
		if chunk == 0 {
			data = e.EncodeHeaderBlock(block)
			out.Data(data)
		} else {
			p := e.EncodeHeaderSet(block)
			for p.HasNext() {
				buf := p.Next(chunk)
				data = append(data, buf...)
				out.Data(buf)
			}
		}
		out.U32(uint32(e.GetDynamicTableSize()))
		return data
	}
	decode := func(b []byte, chunk int) bool {
		c.Op('D')
		in.U32(uint32(chunk))
		in.Data(b)
		ok := d.StartDecodingBlock()
		for ok {
			n := chunk
			if n > len(b) {
				n = len(b)
			}
			buf := append([]byte(nil), b[:n]...)
			db := decoder.New(buf)
			ok = d.DecodeFragment(&db)
			out.U32(uint32(db.Offset()))
			out.Bool(ok)
			if ok && db.HasData() {
				t.Fatal("unused bytes")
			}
			for i := range buf {
				buf[i] = 0xdd
			}
			b = b[db.Offset():]
			if len(b) == 0 {
				break
			}
		}
		if ok {
			ok = d.EndDecodingBlock()
		}
		out.Bool(ok)
		out.U8(byte(d.ErrorCode()))
		out.U32(uint32(d.GetDynamicTableSize()))
		return ok
	}
	reset(32768)
	for i := 0; i < 800; i++ {
		if i%73 == 0 {
			setting(0)
			setting(8192)
		} else if i%13 == 0 {
			setting(uint32(r.Intn(16000)))
		}
		if i%19 == 0 {
			n := r.Intn(5000)
			c.Op('B')
			in.U32(uint32(n))
			e.SetHeaderTableSizeBound(uint64(n))
		}
		headers := common.Headers{
			{Name: "accept", Value: "*/*"}, {Name: ":method", Value: "CONNECT"},
			{Name: ":authority", Value: "www.example." + strconv.Itoa(i%17) + ":443"},
			{Name: "cookie", Value: "  a=b;  c=d; e=; ;\t"}, {Name: "cache-control", Value: "no-cache"},
			{Name: "x-1", Value: "v1"}, {Name: "x-2", Value: "v2"}, {Name: "X-1", Value: "v3"},
		}
		b := make([]byte, r.Intn(270))
		r.Read(b)
		headers = append(headers, common.Header{Name: "x-bin", Value: string(b)})
		data := encode(headers, []int{0, 1, 7, 64, 127}[i%5])
		if !decode(data, []int{1, 8, 13, 1024}[i%4]) {
			t.Fatalf("generated block %d rejected %v", i, d.ErrorCode())
		}
		if d.GetDynamicTableSize() != e.GetDynamicTableSize() {
			t.Fatalf("table mismatch %d", i)
		}
	}
	for _, text := range []string{"", "80", "ff", "0080", "000000", "000000ff", "7f7f00", "3f813f", "2000", "8220", "202020", "4001618100", "4081ff00", "40016184ffffffff", "ffffffffffff7f", "00ffffffffffff7f", "017fffffffffff7f", "0081ffffffffffffffffffff0000", "000161ffffffffffffffffffffff01"} {
		b, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		for _, chunk := range []int{1, 2, 20} {
			reset(250)
			decode(b, chunk)
			reset(16)
			setting(10)
			setting(2000)
			decode(b, chunk)
		}
	}
	for i := 0; i < 4096; i++ {
		reset(256)
		b := make([]byte, 1+r.Intn(140))
		r.Read(b)
		if i < 256 {
			b[0] = byte(i)
		}
		decode(b, 1+r.Intn(48))
	}
	c.Check(t, "QUICHE_HPACK_REFERENCE", "582ae0ae3d0bfa17e3908e7b6976e6b46d44fe79a3fadd811554a5149500aa43")
}

func TestRFC7541Requests(t *testing.T) {
	requests := []common.Headers{
		{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "http"}, {Name: ":path", Value: "/"}, {Name: ":authority", Value: "www.example.com"}},
		{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "http"}, {Name: ":path", Value: "/"}, {Name: ":authority", Value: "www.example.com"}, {Name: "cache-control", Value: "no-cache"}},
		{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"}, {Name: ":path", Value: "/index.html"}, {Name: ":authority", Value: "www.example.com"}, {Name: "custom-key", Value: "custom-value"}},
	}
	e := NewHpackEncoder()
	for i, expected := range []string{"828684418cf1e3c2e5f23a6ba0ab90f4ff", "828684be5886a8eb10649cbf", "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"} {
		b := e.EncodeHeaderBlock(headerblock.New(requests[i]))
		if hex.EncodeToString(b) != expected {
			t.Fatalf("RFC 7541 C.4.%d got %x", i+1, b)
		}
	}
}

func TestEntryTypeDecoderFirstByte(t *testing.T) {
	for _, tc := range []struct {
		prefix, mask byte
		typ          HpackEntryType
	}{
		{0x00, 0x0f, UnindexedLiteralHeader},
		{0x10, 0x0f, NeverIndexedLiteralHeader},
		{0x20, 0x1f, DynamicTableSizeUpdate},
		{0x40, 0x3f, IndexedLiteralHeader},
		{0x80, 0x7f, IndexedHeader},
	} {
		for i := byte(0); i <= tc.mask; i++ {
			b := tc.prefix | i
			var d HpackEntryTypeDecoder
			db := decoder.New([]byte{b})
			status := d.Start(&db)
			if !db.Empty() || d.EntryType() != tc.typ {
				t.Fatalf("prefix %02x type %d", b, d.EntryType())
			}
			want := uint64(i)
			if i == tc.mask {
				if status != DecodeInProgress {
					t.Fatalf("prefix %02x did not request another byte", b)
				}
				db = decoder.New([]byte{0x80, 0x01})
				status = d.Resume(&db)
				want += 128
			}
			if status != DecodeDone || d.Varint() != want || !db.Empty() {
				t.Fatalf("prefix %02x returned (%d,%d), want %d", b, status, d.Varint(), want)
			}
		}
	}
}

type headerBlockRecorder struct {
	starts, headers, ends    int
	compressed, uncompressed uint64
}

func (r *headerBlockRecorder) OnHeaderBlockStart()         { r.starts++ }
func (r *headerBlockRecorder) OnHeader(name, value string) { r.headers++ }
func (r *headerBlockRecorder) OnHeaderBlockEnd(uncompressed, compressed uint64) {
	r.ends++
	r.uncompressed = uncompressed
	r.compressed = compressed
}

func TestDecoderAdapterRestoresNoOpHandler(t *testing.T) {
	a := NewHpackDecoderAdapter()
	var r headerBlockRecorder
	for i := 0; i < 3; i++ {
		if i == 1 {
			a.HandleControlFrameHeadersStart(&r)
		}
		if !a.HandleControlFrameHeadersData(nil) || !a.HandleControlFrameHeadersData([]byte{0x82}) || !a.HandleControlFrameHeadersComplete() {
			t.Fatalf("block %d failed: %v", i, a.ErrorCode())
		}
	}
	if r.starts != 1 || r.headers != 1 || r.ends != 1 || r.uncompressed != uint64(len(":methodGET")) || r.compressed != 1 {
		t.Fatalf("callbacks %+v", r)
	}
}

func TestDecoderStringBufferOwnership(t *testing.T) {
	var b HpackDecoderStringBuffer
	for _, buffer := range []bool{false, true} {
		input := []byte("name:value")
		b.OnStart(false, 4)
		if !b.OnData(input[:4]) || !b.OnEnd() || b.IsBuffered() {
			t.Fatal("one plain fragment should be borrowed")
		}
		if view := b.str(); len(view) != 4 || cap(view) != 4 || &view[0] != &input[0] {
			t.Fatal("the borrowed view must be limited to the field")
		}
		if buffer {
			b.BufferStringIfUnbuffered()
			input[0] = 'X'
			if !b.IsBuffered() || string(b.str()) != "name" {
				t.Fatal("the field must be buffered before releasing the fragment")
			}
		}
		name := extractString(&b)
		input[0] = 'Y'
		if name != "name" || b.state != stringReset || b.value != nil {
			t.Fatal("extract must release the input and own the field")
		}
	}
}

func TestDecoderDynamicTableWrapAndClear(t *testing.T) {
	const size = HpackEntrySizeOverhead + 2
	var table HpackDecoderDynamicTable
	table.DynamicTableSizeUpdate(3 * size)
	for i := 0; i < 20; i++ {
		table.Insert("x", strconv.Itoa(i%10))
		for j := 0; j < 3 && j <= i; j++ {
			if e := table.Lookup(uint64(j)); e == nil || e.Value() != strconv.Itoa((i-j)%10) {
				t.Fatalf("insert %d, index %d = %v", i, j, e)
			}
		}
		if table.Lookup(3) != nil {
			t.Fatal("retained an evicted entry")
		}
	}
	capacity := table.table.Capacity()
	table.DynamicTableSizeUpdate(size)
	table.Insert("x", "10")
	if table.Lookup(0) != nil || table.currentSize != 0 || table.table.Capacity() != capacity {
		t.Fatal("oversized entry should clear the table and retain its storage")
	}
}
