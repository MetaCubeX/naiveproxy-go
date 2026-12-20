package http

import (
	"bytes"
	"encoding/hex"
	"io"
	"reflect"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

func newTestSpdySession(max uint64) *SpdySession {
	s := NewSpdySession()
	s.SetMaxInboundHeaderListSize(max)
	s.Initialize(nil, nil)
	return s
}

type datagramRecorder struct {
	streamID uint64
	payload  string
	calls    int
}

func (r *datagramRecorder) OnHTTP3Datagram(id uint64, payload []byte) {
	r.streamID, r.payload = id, string(payload)
	r.calls++
}

func TestHTTPDatagramDispatch(t *testing.T) {
	s := newTestSpdySession(1 << 18)
	invalid := unhex("c000000040000000") // 1 << 30
	s.OnDatagramReceived(invalid, nil)
	if s.SupportsH3Datagram() || s.Err != nil {
		t.Fatal("inspected datagram before negotiation")
	}
	if !s.OnSettingsFrame(SettingsFrame{SettingsH3Datagram: 1}) || !s.SupportsH3Datagram() {
		t.Fatal("missing negotiated datagram support", s.Err)
	}
	stream := NewSpdyStream(s, 4, nil, nil)
	rec := new(datagramRecorder)
	stream.datagramVisitor = rec
	var ids []uint64
	find := func(id uint64) *SpdyStream {
		ids = append(ids, id)
		if id == stream.id {
			return stream
		}
		return nil
	}
	for _, d := range [][]byte{nil, {0x40}, {0xc0, 0}, {2}, {1, 'x'}} {
		s.OnDatagramReceived(d, find)
	}
	if rec.calls != 0 || !reflect.DeepEqual(ids, []uint64{8, 4}) || s.Err != nil {
		t.Fatal("malformed, unknown or early datagram was dispatched", ids, rec, s.Err)
	}
	stream.headersDecompressed = true
	s.OnDatagramReceived([]byte{0x40, 1, 'o', 'k'}, find)
	if rec.calls != 1 || rec.streamID != 4 || rec.payload != "ok" {
		t.Fatal("incorrect datagram stream or prefix", rec)
	}
	stream.datagramVisitor = nil
	s.OnDatagramReceived([]byte{1, 'x'}, find)
	s.OnDatagramReceived(unhex("bfffffff"), find)
	if rec.calls != 1 || ids[len(ids)-1] != 1<<32-4 || s.Err != nil {
		t.Fatal("visitor or stream ID limit", ids, rec, s.Err)
	}
	s.OnDatagramReceived(invalid, nil)
	if s.Err == nil || s.Err.Code != HTTPFrameError || s.Err.Detail != "Received HTTP Datagram with invalid quarter stream ID 1073741824" {
		t.Fatal("wrong quarter stream ID error", s.Err)
	}
}

type capturedStream struct {
	bytes.Buffer
	depth       int
	writeDepths []int
	writeSizes  []int
	batchEnds   []int
}

func (c *capturedStream) ScopedPacketFlusher() func() {
	c.depth++
	return func() {
		c.depth--
		if c.depth == 0 {
			c.batchEnds = append(c.batchEnds, len(c.writeSizes))
		}
	}
}

func (c *capturedStream) WriteOrBufferData(data []byte, fin bool) error {
	if fin {
		panic("unexpected critical stream FIN")
	}
	if c.depth == 0 {
		panic("missing packet flusher")
	}
	c.writeDepths = append(c.writeDepths, c.depth)
	c.writeSizes = append(c.writeSizes, len(data))
	_, err := c.Write(data)
	return err
}

func (c *capturedStream) BufferedDataBytes() uint64 { return 0 }

func (c *capturedStream) WriteHeadersFrame(header, encodedHeaders []byte, fin bool) error {
	if !bytes.Equal(header, SerializeHeadersFrameHeader(uint64(len(encodedHeaders)))) {
		panic("incorrect HEADERS frame prefix")
	}
	return c.WriteOrBufferData(append(header, encodedHeaders...), fin)
}

type headerObserver struct {
	stream          *SpdyStream
	input           []byte
	fin             bool
	available       int
	consumed        uint64
	unblocked       int
	block, trailers *common.HttpHeaderBlock
}

func (o *headerObserver) newStream(session *SpdySession, id uint64) *SpdyStream {
	o.stream = NewSpdyStream(session, id, o, o)
	return o.stream
}

func (o *headerObserver) PeekRegion(offset uint64) ([]byte, error) {
	if offset < uint64(len(o.input)) {
		return o.input[offset:], nil
	}
	if o.fin && o.consumed == uint64(len(o.input)) {
		return nil, io.EOF
	}
	return nil, nil
}

func (o *headerObserver) deliver(data []byte) int {
	before := o.stream.SequencerOffset()
	o.input = append(o.input, data...)
	o.stream.OnDataAvailable()
	return int(o.stream.SequencerOffset() - before)
}

func (o *headerObserver) onFin() {
	o.fin = true
	o.stream.OnDataAvailable()
}

func (o *headerObserver) OnBodyAvailable()              { o.available++ }
func (o *headerObserver) MarkConsumed(n uint64)         { o.consumed += n }
func (o *headerObserver) ResetWithError(uint64, func()) {}
func (o *headerObserver) ReadState() core.StreamReadState {
	return core.StreamReadState{FinReceived: o.fin, SequencerClosed: o.fin && o.consumed == uint64(len(o.input))}
}
func (o *headerObserver) OnInitialHeadersComplete(headers qpack.QuicHeaderList, frameLen uint64) {
	o.stream.OnInitialHeadersComplete(headers, frameLen)
	if o.stream.ResetCode != 0 {
		return
	}
	o.block = headerblock.New(headers.Headers)
	o.stream.ConsumeHeaderList()
}

func (o *headerObserver) OnTrailingHeadersComplete(trailers *common.HttpHeaderBlock, _ uint64) {
	o.trailers = trailers
}

func (o *headerObserver) OnHeadersUnblocked(error) { o.unblocked++ }

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Captured on loopback with the original v154.0.8037.49-5 AArch64 client
// and an aioquic peer advertising capacity 4096 and 16 blocked streams.
// The original random words used for GREASE and padding values are fixed
// inputs. Check the full stream type, settings, priority, request headers,
// and both QPACK instruction streams, including the second CONNECT.
func TestNaiveCapture(t *testing.T) {
	var encoder, decoder, commands capturedStream
	var types []uint64
	open := func(typ uint64) qpack.StreamWriter {
		types = append(types, typ)
		switch typ {
		case ControlStream:
			return &commands
		case QpackDecoderStream:
			return &decoder
		case QpackEncoderStream:
			return &encoder
		}
		t.Fatalf("unexpected stream type %d", typ)
		return nil
	}
	s := NewSpdySession()
	if s.MaxInboundHeaderListSize != DefaultMaxUncompressedHeaderSize || len(s.settings) != 0 {
		t.Fatal("settings initialized before the Chromium header limit")
	}
	s.SetMaxInboundHeaderListSize(256 * 1024)
	s.Initialize(open, bytes.NewReader(unhex("e7a98c426be4e41849c3d393be")))
	s.MaybeInitializeHttp3UnidirectionalStreams(open, nil)
	if len(types) != 3 || types[0] != 0 || types[1] != 3 || types[2] != 2 {
		t.Fatalf("static stream order %v", types)
	}

	check := func(got []byte, err error, want string) {
		t.Helper()
		if err != nil || s.Err != nil || !bytes.Equal(got, unhex(want)) {
			t.Fatalf("got %x, want %s, err %v, session %v", got, want, err, s.Err)
		}
	}
	writeHeaders := func(stream *SpdyStream, block *common.HttpHeaderBlock) []byte {
		var writer capturedStream
		n, err := stream.WriteHeaders(&writer, block, false)
		if err != nil || n+len(SerializeHeadersFrameHeader(uint64(n))) != writer.Len() {
			t.Fatalf("WriteHeaders returned %d, %v with %d stream bytes", n, err, writer.Len())
		}
		return writer.Bytes()
	}
	err := s.SendInitialData()
	check(commands.Bytes(), err, "00041b018001000006800400000740643301c00000080f08931a98e4e46bc0000011e6a4a5f801be")
	checkPriority := func(st *SpdyStream, p core.HttpStreamPriority, want string) {
		t.Helper()
		commands.Reset()
		err := st.MaybeSendPriorityUpdateFrame(p)
		check(commands.Bytes(), err, want)
	}
	if !reflect.DeepEqual(commands.writeDepths, []int{2, 2, 2}) {
		t.Fatalf("expected nested initial-data and SETTINGS flushers, got %v", commands.writeDepths)
	}
	if !reflect.DeepEqual(commands.writeSizes, []int{1, 29, 10}) || !reflect.DeepEqual(commands.batchEnds, []int{3}) {
		t.Fatalf("control fragments %v, batches %v", commands.writeSizes, commands.batchEnds)
	}
	defaultTunnel := core.HttpStreamPriority{Urgency: 3, Incremental: true}
	var o headerObserver
	preamble := o.newStream(s, 0)
	checkPriority(preamble, defaultTunnel, "800f0700020069")
	checkPriority(preamble, core.HttpStreamPriority{Urgency: 0, Incremental: true}, "800f07000700753d302c2069")
	first := headerblock.New(common.Headers{
		{Name: ":method", Value: "GET"},
		{Name: ":authority", Value: "proxy.example:53669"},
		{Name: ":scheme", Value: "https"},
		{Name: ":path", Value: "/"},
		{Name: "sec-ch-ua", Value: "\"Chromium\";v=\"154\", \"Google Chrome\";v=\"154\", \"Not A(Brand\";v=\"99\""},
		{Name: "sec-ch-ua-mobile", Value: "?0"},
		{Name: "sec-ch-ua-platform", Value: "\"Linux\""},
		{Name: "upgrade-insecure-requests", Value: "1"},
		{Name: "user-agent", Value: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"},
		{Name: "accept", Value: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
		{Name: "sec-fetch-site", Value: "none"},
		{Name: "sec-fetch-mode", Value: "navigate"},
		{Name: "sec-fetch-user", Value: "?1"},
		{Name: "sec-fetch-dest", Value: "document"},
		{Name: "accept-encoding", Value: "gzip, deflate, br, zstd"},
		{Name: "accept-language", Value: "en-US,en;q=0.9"},
		{Name: "priority", Value: "u=0, i"},
	})
	check(writeHeaders(preamble, first), nil, "0141af0000d1508faec3f9f4b97c8e9ae82dc6d971c7ffd7c12f004148b1275ad1ffb8fe6f4f61e935b4ff3f7de0fe42db5fcfd29fce239e6a0aa5e9ec3d25fe7efbc1fc85b6bf9fa53f9d274a90ff576c1d527f3f7de0fe5f7ff92f044148b1275ad1ad49e33505023f302f064148b1275ad1ad5d034ca7b29f07224c696e757822ff1f5f50ced07f66a281b0dae053fafc087ed4ce6aadf2a7979c89c6bfb521aeba0bc8b1e632586d975765c53facd8f7e8cff4a506ea5531149d4ffda97a7b0f49580b6d2e05c0b814dc394761986d975765cf5f0ee5497ca589d34d1f43aeba0c41a4c7a98f33a69a3fdf9a68fa1d75d0620d263d4c79a68fbed00177fe8d48e62b03ee697e8d48e62b1e0b1d7f46a4731581d754df5f2c7cfdf6800bbdf43aeba0c41a4c7a9841a6a8b22c5f249c754c5fbef046cfdf6800bbbf2f034148b4a549275906497f83a8f5172f034148b4a549275a93c85f86a87dcd30d25f2f034148b4a549275ad416cf023f312f034148b4a549275a42a13f8690e4b692d49f5f10929bd9abfa5242cb40d25fa523b3e94f684c9f5f398b2d4b70ddf45abefb4005df2eaec31ec327d785b6007d286f")
	check(encoder.Bytes(), nil, "")
	check(decoder.Bytes(), nil, "")
	var input controlInput
	for _, typ := range []uint64{ControlStream, QpackEncoderStream, QpackDecoderStream} {
		if s.ProcessReadUnidirectionalPendingStream(typ, &input) == nil {
			t.Fatal(s.Err)
		}
	}
	input.deliver(s.receiveControlStream, unhex("040e0150000710068001000008012101"))
	input.deliver(s.qpackEncoderReceiveStream, unhex("3fe11f"))
	o.deliver(unhex("01150000d92f07ac72486aa6593eab2ad616ba3d7f0131"))
	o.onFin()
	s.Decoder.FlushDecoderStream()
	check(decoder.Bytes(), nil, "")
	if code, ok := ParseHeaderStatusCode(o.block); !ok || code != 200 {
		t.Fatal(o.block)
	}
	var o4 headerObserver
	st := o4.newStream(s, 4)
	checkPriority(st, defaultTunnel, "800f0700020469")
	checkPriority(st, defaultTunnel, "")
	connect := headerblock.New(common.Headers{
		{Name: ":method", Value: "CONNECT"},
		{Name: ":authority", Value: "target.example:443"},
		{Name: "padding", Value: "#,(&>?((!!?*<&#)XXXXXXXX"},
		{Name: "x-test", Value: "value"},
		{Name: "padding-type-request", Value: "1, 0"},
		{Name: "proxy-authorization", Value: "Basic ZGVtbzpwYXNz"},
	})
	check(writeHeaders(st, connect), nil, "01080600cf8483828180")
	check(encoder.Bytes(), nil, "023fe11fc08d48ec98a95cbe474d7416e34d3365ac72486aa618232c28263e3f282821213f2a3c262329585858585858585865f2b24a84ff84ee3a2d2f6fac72486aa6593eab2ad617b5a5427f830fd2806eaec3f9f4b0ed4ce7b0dec6931eaf8fba34188a7ee2e298fdd7e39fe69f7f")
	encoder.Reset()
	input.deliver(s.qpackDecoderReceiveStream, unhex("84"))
	// Deliver the response first to force a blocked section. The decoder
	// stream acknowledgement must wait for the peer's encoder stream.
	o4.deliver(unhex("01040280d910"))
	if !st.BlockedOnDecodingHeaders() || o4.block != nil {
		t.Fatal("response did not block", s.Err)
	}
	s.Decoder.FlushDecoderStream()
	check(decoder.Bytes(), nil, "")
	input.deliver(s.qpackEncoderReceiveStream, unhex("6eac72486aa6593eab2ad616ba3d7f0131"))
	if st.BlockedOnDecodingHeaders() || o4.unblocked != 1 || o4.block == nil {
		t.Fatal("response did not unblock", s.Err)
	}
	s.Decoder.FlushDecoderStream()
	check(decoder.Bytes(), nil, "0384")
	if !reflect.DeepEqual(decoder.writeSizes, []int{1, 1}) || !reflect.DeepEqual(decoder.batchEnds, []int{2}) {
		t.Fatalf("decoder fragments %v, batches %v", decoder.writeSizes, decoder.batchEnds)
	}
	decoder.Reset()
	var o8 headerObserver
	next := o8.newStream(s, 8)
	checkPriority(next, defaultTunnel, "800f0700020869")
	connect.Insert("padding", "&<(!>+@)?;!@?@&,XXXXXXXXXXXX")
	check(writeHeaders(next, connect), nil, "01080700cf8580838281")
	check(encoder.Bytes(), nil, "831c263c28213e2b40293f3b21403f40262c585858585858585858585858")
	input.deliver(s.qpackDecoderReceiveStream, unhex("88"))
	st.ResetWithError(StreamCancelled)
	s.Decoder.FlushDecoderStream()
	check(decoder.Bytes(), nil, "44")
	decoder.Reset()
	input.deliver(s.qpackDecoderReceiveStream, unhex("44"))
	o8.deliver(unhex("01040200d980"))
	s.Decoder.FlushDecoderStream()
	check(decoder.Bytes(), nil, "88")
	if !reflect.DeepEqual(headerblock.Consolidated(o.block), headerblock.Consolidated(o4.block)) || !reflect.DeepEqual(headerblock.Consolidated(o.block), headerblock.Consolidated(o8.block)) {
		t.Fatal("decoded response headers differ across QPACK contexts")
	}
}

func TestControlStreamOwnsSettings(t *testing.T) {
	var commands capturedStream
	settings := SettingsFrame{SettingsQpackBlockedStreams: 100}
	control := NewSendControlStream(&commands, settings, nil)
	settings[SettingsQpackBlockedStreams] = 0
	if err := control.MaybeSendSettingsFrame(); err != nil {
		t.Fatal(err)
	}
	got := SettingsFrame{}
	if !DecodeSettings(commands.Bytes()[1:], got) || got[SettingsQpackBlockedStreams] != 100 || got[0x40] != 20 {
		t.Fatalf("settings changed after construction: %v", got)
	}
	if len(control.settings) != 1 || len(settings) != 1 {
		t.Fatal("greasing altered stored settings")
	}
}

func TestStreamErrorKeepsFirstCloseReason(t *testing.T) {
	s := newTestSpdySession(1 << 18)
	var observer headerObserver
	observer.newStream(s, 0)
	// A SETTINGS frame cannot appear on a request stream.
	observer.deliver([]byte{byte(Settings), 0})
	first := s.Err
	if first == nil || first.Code != HTTPFrameUnexpectedOnSpdyStream || first.Detail != "Settings frame received on data stream" {
		t.Fatalf("wrong request stream error: %v", first)
	}
	control := NewReceiveControlStream(nil, s)
	// A second decoder can still issue a callback before the packet loop
	// observes the close. It must not replace the original transport reason.
	control.decoder.raiseError(HTTPFrameError, "second error")
	if s.Err != first || control.decoder.ErrorCode() != HTTPFrameError {
		t.Fatalf("subsequent control error replaced the close reason: %v", s.Err)
	}
}
