package core

import (
	"math/rand"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/internal/reference"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

func TestHeaderAndBodyReference(t *testing.T) {
	var c reference.Comparison
	rng := rand.New(rand.NewSource(47003))
	check := func(list qpack.QuicHeaderList) {
		c.Op('U')
		c.Input.U32(uint32(len(list.Headers)))
		for _, e := range list.Headers {
			c.Input.StringField(e.Name)
			c.Input.StringField(e.Value)
			c.Output.Bool(http2.IsValidHeaderName(e.Name))
		}
		length := int64(-1)
		var headers, trailers common.HttpHeaderBlock
		c.Output.Bool(CopyAndValidateHeaders(list, &length, &headers))
		c.Output.U64(uint64(length))
		c.Output.Bool(CopyAndValidateTrailers(list, &trailers))
		for _, block := range []*common.HttpHeaderBlock{&headers, &trailers} {
			c.Output.U32(uint32(block.Len()))
			for _, e := range headerblock.Consolidated(block) {
				c.Output.StringField(e.Name)
				c.Output.StringField(e.Value)
			}
		}
	}
	keys := []string{"content-length", "content-length", ":status", "", "status", "content-type", "set-cookie", "cookie", "host", "connection", "a\r\n", ":", "A", "aG", "x-a", "test", "v", "v"}
	values := []string{"", "0", " +1", "001", "-1", "42", "4\x004", "4\x0005", "9223372036854775808", "18446744073709551615", "18446744073709551616", "0xbeef", "a", "b", "c", "status", "\t", "\x00a", "\xff"}
	for i := 0; i < 256; i++ {
		var list qpack.QuicHeaderList
		list.OnHeader(string([]byte{byte(i)}), "test")
		check(list)
	}
	for i := 0; i < 4096; i++ {
		var list qpack.QuicHeaderList
		n := rng.Intn(10)
		for j := 0; j < n; j++ {
			key := keys[rng.Intn(len(keys))]
			if i%7 == 0 {
				key = "content-length"
			}
			list.OnHeader(key, values[rng.Intn(len(values))])
		}
		check(list)
	}
	for i := 0; i < 512; i++ {
		c.Op('B')
		var m StreamBodyManager
		n := 4 + rng.Intn(40)
		c.Input.U32(uint32(n))
		for j := 0; j < n; j++ {
			op := []byte{0, 0, 0, 1, 1, 1, 1, 2, 3, 3, 3, 4}[rng.Intn(12)]
			c.Input.U8(op)
			switch op {
			case 0:
				length := rng.Uint32()
				c.Input.U32(length)
				c.Output.U64(m.OnNonBody(uint64(length)))
			case 1:
				body := make([]byte, 1+rng.Intn(50))
				rng.Read(body)
				c.Input.Data(body)
				m.OnBody(body)
			case 2:
				count := rng.Intn(m.ReadableBytes() + 1)
				c.Input.U32(uint32(count))
				c.Output.U64(m.OnBodyConsumed(count))
			case 3:
				body := make([]byte, rng.Intn(65))
				c.Input.U32(uint32(len(body)))
				var n int
				consumed := m.ReadBody([][]byte{body}, &n)
				c.Output.U64(consumed)
				c.Output.Data(body[:n])
			case 4:
				m.Clear()
			}
			var vec [3][]byte
			n := m.PeekBody(vec[:])
			c.Output.U8(byte(n))
			for _, b := range vec[:n] {
				c.Output.Data(b)
			}
			c.Output.U64(uint64(m.ReadableBytes()))
			c.Output.U64(m.TotalBodyBytesReceived())
		}
	}
	c.Check(t, "QUICHE_HTTP3_REFERENCE", "e18b3c1b5b620f852abfa820c502424e86f4fcae9dddbbdcf8879ef33c4aa936")
}

func TestInitialHeadersHaveIndependentStorage(t *testing.T) {
	var o headerObserver
	stream := o.newStream(t, newTestSpdySession(1<<18), 0)
	var headers qpack.QuicHeaderList
	headers.OnHeader(":status", "200")
	headers.OnHeaderBlockEnd(10, 3)
	stream.OnInitialHeadersComplete(headers, 3)
	headers.Headers[0].Value = "201"
	if stream.headerList.Headers[0].Value != "200" || stream.headerList.UncompressedHeaderBytes != 10 || stream.headerList.CompressedHeaderBytes != 3 {
		t.Fatalf("stream headers changed with caller: %+v", stream.headerList)
	}
	stream.ConsumeHeaderList()
	if !stream.FinishedReadingHeaders() || headers.Headers[0].Value != "201" {
		t.Fatal("consume affected caller's header list")
	}
}
