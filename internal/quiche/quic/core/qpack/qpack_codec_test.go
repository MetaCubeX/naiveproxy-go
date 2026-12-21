package qpack

import (
	"bytes"
	"encoding/hex"
	"math"
	"math/rand"
	"strconv"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/internal/reference"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

type sender struct {
	tag      byte
	buffered uint64
	data     []byte
	out      *reference.Buffer
}

func (s *sender) WriteStreamData(data []byte) {
	s.out.U8(s.tag)
	s.out.Data(data)
	s.data = append(s.data, data...)
}
func (s *sender) NumBytesBuffered() uint64 { return s.buffered }
func (s *sender) take() []byte             { b := s.data; s.data = nil; return b }

type streamErrors struct {
	out    *reference.Buffer
	errors int
}

func (e *streamErrors) OnDecoderStreamError(code ErrorCode, msg string) {
	e.out.U8('d')
	e.out.U32(uint32(code))
	e.out.StringField(msg)
	e.errors++
}
func (e *streamErrors) OnEncoderStreamError(code ErrorCode, msg string) {
	e.out.U8('e')
	e.out.U32(uint32(code))
	e.out.StringField(msg)
	e.errors++
}

type recordHeaders struct {
	id       uint32
	out      *reference.Buffer
	acc      *DecodedHeadersAccumulator
	done     bool
	err      ErrorCode
	exceeded bool
	headers  common.Headers
}

func (h *recordHeaders) OnHeadersDecoded(list QuicHeaderList, exceeded bool) {
	h.out.U8('H')
	h.out.U32(h.id)
	h.out.Bool(exceeded)
	h.out.U64(list.UncompressedHeaderBytes)
	h.out.U64(list.CompressedHeaderBytes)
	for _, e := range list.Headers {
		h.out.U8(1)
		h.out.StringField(e.Name)
		h.out.StringField(e.Value)
	}
	h.out.U8(0)
	h.done = true
	h.exceeded = exceeded
	h.headers = list.Headers
}
func (h *recordHeaders) OnHeaderDecodingError(code ErrorCode, msg string) {
	h.out.U8('!')
	h.out.U32(h.id)
	h.out.U32(uint32(code))
	h.out.StringField(msg)
	h.err = code
	h.done = true
}

type peerPair struct {
	reference.Comparison
	errors       streamErrors
	sendE, sendD sender
	e            *QpackEncoder
	d            *QpackDecoder
	streams      map[uint32]*recordHeaders
}

func (c *peerPair) reset(capacity, blocked uint64, huffman, cookie bool) {
	c.Op('R')
	in := &c.Input
	in.U64(capacity)
	in.U64(blocked)
	in.Bool(huffman)
	in.Bool(cookie)
	for _, h := range c.streams {
		h.acc.Close()
	}
	if c.d != nil {
		c.d.Close()
	}
	c.errors = streamErrors{out: &c.Output}
	c.sendE = sender{tag: 'A', out: &c.Output}
	c.sendD = sender{tag: 'B', out: &c.Output}
	c.streams = make(map[uint32]*recordHeaders)
	encoding := HuffmanDisabled
	if huffman {
		encoding = HuffmanEnabled
	}
	crumbling := CookieCrumblingDisabled
	if cookie {
		crumbling = CookieCrumblingEnabled
	}
	c.e = NewQpackEncoder(&c.errors, encoding, crumbling)
	c.d = NewQpackDecoder(capacity, blocked, &c.errors)
	c.e.SetQpackStreamSenderDelegate(&c.sendE)
	c.d.SetQpackStreamSenderDelegate(&c.sendD)
	c.e.SetMaximumDynamicTableCapacity(capacity)
	c.e.SetMaximumBlockedStreams(blocked)
}
func (c *peerPair) setCapacity(n uint64) { c.Op('T'); c.Input.U64(n); c.e.SetDynamicTableCapacity(n) }
func (c *peerPair) setBlocked(n uint64) {
	c.Op('M')
	c.Input.U64(n)
	c.Output.Bool(c.e.SetMaximumBlockedStreams(n))
}
func (c *peerPair) encode(id uint32, buffered uint64, headers common.Headers) []byte {
	c.Op('E')
	in, out := &c.Input, &c.Output
	in.U32(id)
	in.U64(buffered)
	in.U32(uint32(len(headers)))
	c.sendE.buffered = buffered
	for _, h := range headers {
		in.StringField(h.Name)
		in.StringField(h.Value)
	}
	var sent uint64
	block := c.e.EncodeHeaderList(uint64(id), headerblock.New(headers), &sent)
	out.U8('E')
	out.Data(block)
	out.U64(sent)
	out.Bool(c.e.DynamicTableEntryReferenced())
	return block
}
func (c *peerPair) receive(which byte, chunk int, data []byte) {
	c.Op(which)
	c.Input.U32(uint32(chunk))
	c.Input.Data(data)
	for len(data) > 0 {
		n := chunk
		if n > len(data) {
			n = len(data)
		}
		if which == 'e' {
			c.d.EncoderStreamReceiver().Decode(data[:n])
		} else {
			c.e.DecoderStreamReceiver().Decode(data[:n])
		}
		data = data[n:]
	}
}
func (c *peerPair) flush() {
	c.Op('F')
	c.d.FlushDecoderStream()
}
func (c *peerPair) cancel(id uint32) {
	c.Op('C')
	c.Input.U32(id)
	if h := c.streams[id]; h != nil {
		h.acc.Close()
		delete(c.streams, id)
	}
	c.d.OnStreamReset(uint64(id))
}
func (c *peerPair) decode(id uint32, limit uint64, chunk int, data []byte) *recordHeaders {
	c.Op('D')
	in := &c.Input
	in.U32(id)
	in.U64(limit)
	in.U32(uint32(chunk))
	in.Data(data)
	if old := c.streams[id]; old != nil {
		old.acc.Close()
	}
	h := &recordHeaders{id: id, out: &c.Output}
	h.acc = NewDecodedHeadersAccumulator(uint64(id), c.d, h, limit)
	c.streams[id] = h
	for len(data) > 0 && !h.done {
		n := chunk
		if n > len(data) {
			n = len(data)
		}
		h.acc.Decode(data[:n])
		data = data[n:]
	}
	if !h.done {
		h.acc.EndHeaderBlock()
	}
	c.Output.Bool(c.d.DynamicTableEntryReferenced())
	return h
}

func TestQpackReference(t *testing.T) {
	var c peerPair
	r := rand.New(rand.NewSource(9204))
	for _, capacity := range []uint64{0, 32, 128, 300, 1024, 4096, 65536} {
		for _, blocked := range []uint64{0, 1, 4, 100} {
			c.reset(capacity, blocked, blocked != 4, blocked != 1)
			if capacity > 0 {
				c.setCapacity(capacity)
			}
			c.setBlocked(0)
			var queued []*recordHeaders
			for i := 0; i < 88; i++ {
				id := uint32(4 * i)
				b := make([]byte, r.Intn(75))
				r.Read(b)
				headers := common.Headers{
					{Name: ":authority", Value: "www." + strconv.Itoa(i%9) + ".example:443"}, {Name: ":method", Value: "CONNECT"},
					{Name: "accept", Value: "*/*"}, {Name: "cookie", Value: "\ta=b; c=d;  e=;z;\t"},
					{Name: "foo", Value: "bar"}, {Name: "x-3", Value: "v3"}, {Name: "foo", Value: "second"},
					{Name: "x-" + strconv.Itoa(i%12), Value: string(b)},
				}
				if i%12 == 0 {
					headers = append(headers, common.Header{Name: "x-long", Value: string(bytes.Repeat([]byte{'a'}, 400))})
				}
				if i%10 == 3 {
					headers = append(headers, common.Header{Name: "cookie", Value: "5=2; 6=5 "})
				}
				buffered := uint64(0)
				if i%6 == 5 {
					buffered = 65537
				} else if i%7 == 1 {
					buffered = 65536
				}
				data := c.encode(id, buffered, headers)
				if i%3 == 0 {
					c.receive('e', i%5+1, c.sendE.take())
				}
				h := c.decode(id, 1<<16, []int{1, 4, 17, 8192}[i%4], data)
				queued = append(queued, h)
				if i%4 == 3 {
					c.receive('e', 1+i%7, c.sendE.take())
					for _, x := range queued {
						if !x.done || x.err != 0 || x.exceeded || headerblock.Get(x.headers, ":method") != "CONNECT" {
							t.Fatalf("capacity=%d blocked=%d id=%d done=%v error=%d exceeded=%v", capacity, blocked, x.id, x.done, x.err, x.exceeded)
						}
					}
					queued = nil
					if i%8 == 7 {
						c.cancel(id)
					}
					c.flush()
					c.receive('d', 1+i%3, c.sendD.take())
					if c.errors.errors != 0 {
						t.Fatal("codec rejected generated stream")
					}
				}
			}
		}
	}
	c.Check(t, "QUICHE_QPACK_REFERENCE", "7cdea7369271a5105b118f1b45c37ad07d6b6fdbb1da08e6a2ccd7d2498b2472")
}
func TestQpackMalformedReference(t *testing.T) {
	var c peerPair
	r := rand.New(rand.NewSource(5292))
	for _, text := range []string{"", "01", "0000", "0000d9", "000080", "000010", "00004f", "000000", "00005f8001", "000027ffffffffffff7f", "00002f00", "0000ff", "0000ffffffffffffffffffffff", "00005f0184ffffffff", "0280", "0200", "020010", "028010", "020080", "0200400141", "0280000141", "03801011", "028180", "0100", "0000d9d9d9", "0200d980", "ff81"} {
		b, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		for _, chunk := range []int{1, 3, 64} {
			for _, limit := range []uint64{1, 40, 32768} {
				c.reset(256, 1, true, true)
				c.decode(0, limit, chunk, b)
				c.decode(4, limit, chunk, b)
				c.receive('e', chunk, []byte{0x3f, 0xe1, 0x01, 0x41, 'a', 0x01, 'b', 0x41, 'b', 0x01, 'c'})
				c.flush()
			}
		}
	}
	for i := 0; i < 2400; i++ {
		c.reset(256, 1, true, true)
		b := make([]byte, 2+r.Intn(70))
		r.Read(b)
		if i%4 == 0 {
			b[0] = 0
			b[1] = 0
		}
		switch i % 3 {
		case 0:
			c.decode(0, 1024, 1+i%11, b)
		case 1:
			c.receive('e', i%7+1, b)
		case 2:
			c.receive('d', i%5+1, b)
		}
	}
	c.Check(t, "QUICHE_QPACK_REFERENCE", "5d5773d8965c5dff472fcc0581c886a97449149aa3fab7792b7e566fdad8c457")
}
func TestQpackConversionsReference(t *testing.T) {
	var c reference.Comparison
	in, out := &c.Input, &c.Output
	for _, a := range []uint64{0, 1, 2, 3, 6, 7, 8, 9, 16, 17, 1024, 1025, math.MaxUint64 - 1, math.MaxUint64} {
		for _, b := range []uint64{0, 1, 2, 3, 8, 512, 1024, 1 << 30, 1 << 56} {
			for _, total := range []uint64{0, 1, 2, 3, 5, 6, 10, 27, 512, 1024, 1025, math.MaxUint64 - 1, math.MaxUint64} {
				c.Op('X')
				in.U64(a)
				in.U64(b)
				in.U64(total)
				n := uint64(123)
				out.Bool(EncoderStreamRelativeIndexToAbsoluteIndex(a, b, &n))
				out.U64(n)
				out.Bool(RequestStreamRelativeIndexToAbsoluteIndex(a, b, &n))
				out.U64(n)
				out.Bool(PostBaseIndexToAbsoluteIndex(a, b, &n))
				out.U64(n)
				out.Bool(DecodeRequiredInsertCount(a, b, total, &n))
				out.U64(n)
				if b != 0 {
					out.U64(EncodeRequiredInsertCount(a, b))
				}
			}
		}
	}
	c.Check(t, "QUICHE_QPACK_REFERENCE", "ee94ecfdb7de15eb109145326c9cffb4ad9b2f141051a83afc94e6b41be92e9e")
}

func TestEncoderTableGrowthAndDuplicate(t *testing.T) {
	const size = QpackEntrySizeOverhead + 2
	table := NewQpackEncoderHeaderTable()
	table.SetMaximumDynamicTableCapacity(8 * size)
	table.SetDynamicTableCapacity(8 * size)
	table.InsertEntry("x", "0")
	first := *table.dynamicEntries.Front()
	for i := 1; i < 8; i++ {
		table.InsertEntry("x", strconv.Itoa(i))
	}
	if *table.dynamicEntries.Front() != first {
		t.Fatal("growing the encoder deque moved its first entry")
	}
	table.InsertEntry("x", "7")
	table.SetDynamicTableCapacity(size)
	if got := table.FindHeaderField("x", "7"); got != (MatchResult{NameAndValue, false, 8}) {
		t.Fatalf("duplicate after eviction = %+v", got)
	}
	if got := table.FindHeaderName("x"); got != (MatchResult{Name, false, 8}) {
		t.Fatalf("name after eviction = %+v", got)
	}
}

func TestDecoderDuplicateEvictsSource(t *testing.T) {
	const size = QpackEntrySizeOverhead + 2
	table := NewQpackDecoderHeaderTable()
	table.SetMaximumDynamicTableCapacity(size)
	table.SetDynamicTableCapacity(size)
	table.InsertEntry("x", "0")
	for i := uint64(1); i < 20; i++ {
		entry := table.LookupEntry(false, i-1)
		if entry == nil || entry.Name() != "x" || entry.Value() != "0" {
			t.Fatalf("entry %d = %v", i-1, entry)
		}
		if got := table.InsertEntry(entry.Name(), entry.Value()); got != i {
			t.Fatalf("duplicate index = %d, want %d", got, i)
		}
		if table.LookupEntry(false, i-1) != nil || table.LookupEntry(false, i+1) != nil ||
			table.DroppedEntryCount() != i || table.InsertedEntryCount() != i+1 {
			t.Fatalf("incorrect table bounds after duplicate %d", i)
		}
	}
}

func TestBlockingManagerHeaderAcknowledgement(t *testing.T) {
	b := NewQpackBlockingManager()
	send := func(streamID, index uint64) {
		indices := NewIndexSet()
		indices.Insert(index)
		b.OnHeaderBlockSent(streamID, indices, indices.RequiredInsertCount())
	}
	send(0, 4)
	send(4, 1)
	send(8, 5)
	send(12, 1)
	if !b.OnInsertCountIncrement(2) || !b.StreamIsBlocked(0) || b.StreamIsBlocked(4) ||
		!b.StreamIsBlocked(8) || b.StreamIsBlocked(12) || b.numBlockedStreams != 2 {
		t.Fatal("increment did not unlink the middle and last eligible streams")
	}

	// Add a second and third outstanding header block to the unblocked stream.
	send(4, 2)
	send(4, 6)
	if b.BlockingAllowedOnStream(12, 3) || !b.BlockingAllowedOnStream(4, 3) || b.numBlockedStreams != 3 {
		t.Fatal("blocked stream counted more or less than once")
	}
	if !b.OnHeaderAcknowledgement(4) || b.KnownReceivedCount() != 2 || b.SmallestBlockingIndex() != 1 {
		t.Fatal("first acknowledgement released the other stream's reference")
	}
	b.OnStreamCancellation(12)
	if b.SmallestBlockingIndex() != 2 || !b.OnHeaderAcknowledgement(4) ||
		b.KnownReceivedCount() != 3 || !b.StreamIsBlocked(4) || b.SmallestBlockingIndex() != 4 {
		t.Fatal("wrong header block acknowledged after growing the queue")
	}

	b.OnStreamCancellation(8)
	if b.StreamIsBlocked(8) || b.OnHeaderAcknowledgement(8) || b.numBlockedStreams != 2 {
		t.Fatal("cancellation left a stream in the blocked list")
	}
	if !b.OnHeaderAcknowledgement(4) || b.KnownReceivedCount() != 7 || b.numBlockedStreams != 0 ||
		b.StreamIsBlocked(0) || !b.OnHeaderAcknowledgement(0) || b.SmallestBlockingIndex() != math.MaxUint64 {
		t.Fatal("acknowledgement did not release all references")
	}
}

func TestBlockedDecoderObserverLifetime(t *testing.T) {
	for _, tableFirst := range []bool{false, true} {
		var pair peerPair
		pair.reset(256, 2, true, true)
		pair.decode(0, 1024, 1, []byte{0x02, 0x00, 0x80})
		pair.decode(4, 1024, 1, []byte{0x02, 0x00, 0x80})
		if len(pair.d.headerTable.observers) != 2 {
			t.Fatal("expected both streams to wait for insertion count 1")
		}
		if tableFirst {
			pair.d.Close()
		}
		pair.streams[4].acc.Close()
		pair.streams[4].acc.Close()
		if !tableFirst {
			pair.receive('e', 1, []byte{0x3f, 0xe1, 0x01, 0x41, 'a', 0x01, 'b'})
			if !pair.streams[0].done || pair.streams[0].err != 0 || pair.streams[4].done {
				t.Fatal("wrong observer notified at the common threshold")
			}
			pair.d.Close()
		}
		pair.streams[0].acc.Close()
		if len(pair.d.headerTable.observers) != 0 {
			t.Fatal("observer retained after close")
		}
	}
}
