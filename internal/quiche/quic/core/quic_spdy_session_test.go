package core

import (
	"bytes"
	"encoding/hex"
	"net"
	"reflect"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

func newTestSpdySession(max uint64) *SpdySession {
	transport := new(Session)
	transport.writer = newChromiumPacketWriter(nil)
	transport.visitor = transport
	transport.framer = newQuicFramer()
	transport.sentPacketManager = newTestSentPacketManager(transport, &transport.stats)
	transport.alarmFactory = testAlarmFactory()
	transport.initTestAlarms()
	config := testQuicConfig()
	s := NewSpdySession(transport, &config)
	transport.application = s
	s.SetMaxInboundHeaderListSize(max)
	s.initializeTestCodecs()
	return s
}

func (s *SpdySession) useTestTransport(t *testing.T) {
	t.Helper()
	s.Session = activeTestSession(t)
	s.testClient().SpdySession = s
	s.application = s
}

// Decoder tests use a sequencer or instruction recorder in place of the
// three outgoing streams. TestNaiveCapture exercises full initialization.
func (s *SpdySession) initializeTestCodecs() {
	s.FillSettingsFrame()
	s.Encoder = qpack.NewQpackEncoder(s, qpack.HuffmanEnabled, qpack.CookieCrumblingEnabled)
	s.Decoder = qpack.NewQpackDecoder(s.qpackMaximumDynamicTableCapacity, s.qpackMaximumBlockedStreams, s)
}

type spdyTestClient struct{ *SpdyStream }

func (*spdyTestClient) OnError(error)    {}
func (*spdyTestClient) OnBodyAvailable() {}

type datagramRecorder struct {
	streamID uint32
	payload  string
	calls    int
}

func (r *datagramRecorder) OnHTTP3Datagram(id uint32, payload []byte) {
	r.streamID, r.payload = id, string(payload)
	r.calls++
}

func TestHTTPDatagramDispatch(t *testing.T) {
	s := newTestSpdySession(1 << 18)
	s.useTestTransport(t)
	invalid := httpHex("c000000040000000") // 1 << 30
	s.OnDatagramReceived(invalid)
	if s.SupportsH3Datagram() || s.Err() != nil {
		t.Fatal("inspected datagram before negotiation")
	}
	if !s.OnSettingsFrame(SettingsFrame{SettingsH3Datagram: 1}) || !s.SupportsH3Datagram() {
		t.Fatal("missing negotiated datagram support", s.Err())
	}
	stream := NewSpdyStream(4, s)
	rec := new(datagramRecorder)
	stream.datagramVisitor = rec
	stream.SetClientStream(&spdyTestClient{stream})
	s.ActivateStream(stream.Stream)
	s.streamMap[8] = &Stream{id: 8, isStatic: true}
	for _, d := range [][]byte{nil, {0x40}, {0xc0, 0}, {2}, {1, 'x'}} {
		s.OnDatagramReceived(d)
	}
	if rec.calls != 0 || s.getActiveStream(8) != nil || s.getActiveStream(4) == nil || s.Err() != nil {
		t.Fatal("malformed, unknown or early datagram was dispatched", rec, s.Err())
	}
	stream.headersDecompressed = true
	s.OnDatagramReceived([]byte{0x40, 1, 'o', 'k'})
	if rec.calls != 1 || rec.streamID != 4 || rec.payload != "ok" {
		t.Fatal("incorrect datagram stream or prefix", rec)
	}
	stream.datagramVisitor = nil
	s.OnDatagramReceived([]byte{1, 'x'})
	last := NewSpdyStream(1<<32-4, s)
	last.datagramVisitor = rec
	last.headersDecompressed = true
	last.SetClientStream(&spdyTestClient{last})
	s.ActivateStream(last.Stream)
	s.OnDatagramReceived(httpHex("bfffffff"))
	if rec.calls != 2 || rec.streamID != 1<<32-4 || s.Err() != nil {
		t.Fatal("visitor or stream ID limit", rec, s.Err())
	}
	s.OnDatagramReceived(invalid)
	if frame, ok := s.Err().(*ConnectionError); !ok || frame.internal != qHTTPFrameError || frame.Reason != "Received HTTP Datagram with invalid quarter stream ID 1073741824" {
		t.Fatal("wrong quarter stream ID error", s.Err())
	}
}

type capturedStream struct {
	streamFrameHandler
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

func (c *capturedStream) WriteOrBufferData(data []byte, fin bool) {
	if fin {
		panic("unexpected critical stream FIN")
	}
	if c.depth == 0 {
		panic("missing packet flusher")
	}
	c.writeDepths = append(c.writeDepths, c.depth)
	c.writeSizes = append(c.writeSizes, len(data))
	c.Write(data)
}

func (c *capturedStream) BufferedDataBytes() uint64 { return 0 }

type headerObserver struct {
	accumulatorAtClose bool
	*SpdyStream
	nextOffset           uint64
	fin                  bool
	available, unblocked int
	block                *common.HttpHeaderBlock
}

func (o *headerObserver) newStream(t *testing.T, session *SpdySession, id uint32) *SpdyStream {
	t.Helper()
	if session.sentPacketManager == nil {
		session.useTestTransport(t)
	}
	o.SpdyStream = NewSpdyStream(id, session)
	o.SetClientStream(o)
	session.ActivateStream(o.Stream)
	return o.SpdyStream
}

func (o *headerObserver) deliver(data []byte) int {
	before := o.sequencerOffset
	o.OnStreamFrame(NewStreamFrame(o.id, o.fin, o.nextOffset, data))
	o.nextOffset += uint64(len(data))
	return int(o.sequencerOffset - before)
}

func (o *headerObserver) onFin() {
	o.fin = true
	o.deliver(nil)
}

func (o *headerObserver) OnClose() {
	o.accumulatorAtClose = o.qpackDecodedHeadersAccumulator != nil
	o.SpdyStream.OnClose()
}

func (o *headerObserver) OnError(error)    {}
func (o *headerObserver) OnBodyAvailable() { o.available++ }

func (o *headerObserver) OnInitialHeadersComplete(frameLen uint64, headers qpack.QuicHeaderList) {
	// OnHeadersDecoded clears the blocked bit after delivering the headers.
	if o.SpdyStream.BlockedOnDecodingHeaders() {
		o.unblocked++
	}
	o.SpdyStream.OnInitialHeadersComplete(frameLen, headers)
	if o.streamError.internal != 0 {
		return
	}
	o.block = headerblock.New(headers.Headers)
	o.SpdyStream.ConsumeHeaderList()
}

func httpHex(s string) []byte {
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
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	transport, err := newTestClientSession(a, nil, testServerID(443), false, testClientConfig(), qcrypto.SSLConfig{})
	if err != nil {
		t.Fatal(err)
	}
	transport.alarmFactory = testAlarmFactory()
	s := transport.testClient().SpdySession
	if s.MaxInboundHeaderListSize != DefaultMaxUncompressedHeaderSize || len(s.settings) != 0 {
		t.Fatal("settings initialized before the Chromium header limit")
	}
	s.SetMaxInboundHeaderListSize(256 * 1024)
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	s.MaybeInitializeHttp3UnidirectionalStreams()
	if len(transport.streamMap) != 3 {
		t.Fatal("static stream count", len(transport.streamMap))
	}
	for i, typ := range []uint64{ControlStream, QpackDecoderStream, QpackEncoderStream} {
		if stream := transport.streamMap[2+uint32(i)*4]; stream == nil || testSendStreamType(stream) != typ {
			t.Fatal("static stream order", i, typ)
		}
	}
	// Retain the session's SETTINGS. Capture the writes at the encoder
	// and control stream boundaries, before packet protection.
	s.SendControlStream.staticStreamWriter = &commands
	s.SendControlStream.random = NewQuicheRandom(bytes.NewReader(httpHex("e7a98c426be4e41849c3d393be")))
	s.QpackDecoderSendStream = newQpackSendStream(&decoder, QpackDecoderStream)
	s.Decoder.SetQpackStreamSenderDelegate(s.QpackDecoderSendStream)
	s.QpackEncoderSendStream = newQpackSendStream(&encoder, QpackEncoderStream)
	s.Encoder.SetQpackStreamSenderDelegate(s.QpackEncoderSendStream)
	check := func(got []byte, err error, want string) {
		t.Helper()
		if err != nil || s.Err() != nil || !bytes.Equal(got, httpHex(want)) {
			t.Fatalf("got %x, want %s, err %v, session %v", got, want, err, s.Err())
		}
	}
	writeHeaders := func(stream *SpdyStream, block *common.HttpHeaderBlock) []byte {
		raw := stream.Stream
		n := stream.WriteHeaders(block, false)
		size := raw.sendBuffer.streamOffset
		if err := s.Err(); err != nil || n+len(SerializeHeadersFrameHeader(uint64(n))) != int(size) {
			t.Fatalf("WriteHeaders returned %d, %v with %d stream bytes", n, err, size)
		}
		writer := newWriter(make([]byte, size))
		if !raw.writeStreamData(0, size, &writer) {
			t.Fatal("missing header bytes")
		}
		return writer.Data()
	}
	s.SendInitialData()
	check(commands.Bytes(), nil, "00041b018001000006800400000740643301c00000080f08931a98e4e46bc0000011e6a4a5f801be")
	checkPriority := func(st *SpdyStream, p HttpStreamPriority, want string) {
		t.Helper()
		commands.Reset()
		st.SetPriority(p)
		check(commands.Bytes(), nil, want)
	}
	if !reflect.DeepEqual(commands.writeDepths, []int{2, 2, 2}) {
		t.Fatalf("expected nested initial-data and SETTINGS flushers, got %v", commands.writeDepths)
	}
	if !reflect.DeepEqual(commands.writeSizes, []int{1, 29, 10}) || !reflect.DeepEqual(commands.batchEnds, []int{3}) {
		t.Fatalf("control fragments %v, batches %v", commands.writeSizes, commands.batchEnds)
	}
	defaultTunnel := HttpStreamPriority{Urgency: 3, Incremental: true}
	var o headerObserver
	preamble := o.newStream(t, s, 0)
	checkPriority(preamble, defaultTunnel, "800f0700020069")
	checkPriority(preamble, HttpStreamPriority{Urgency: 0, Incremental: true}, "800f07000700753d302c2069")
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
	s.receiveControlStream = newReceiveControlStream(newPendingStream(3, s.Session), s)
	s.qpackEncoderReceiveStream = newQpackReceiveStream(newPendingStream(7, s.Session), s.Decoder.EncoderStreamReceiver())
	s.qpackDecoderReceiveStream = newQpackReceiveStream(newPendingStream(11, s.Session), s.Encoder.DecoderStreamReceiver())
	deliverControl(s.receiveControlStream.Stream, httpHex("040e0150000710068001000008012101"))
	deliverControl(s.qpackEncoderReceiveStream.Stream, httpHex("3fe11f"))
	o.deliver(httpHex("01150000d92f07ac72486aa6593eab2ad616ba3d7f0131"))
	o.onFin()
	s.Decoder.FlushDecoderStream()
	check(decoder.Bytes(), nil, "")
	if code, ok := ParseHeaderStatusCode(o.block); !ok || code != 200 {
		t.Fatal(o.block)
	}
	var o4 headerObserver
	st := o4.newStream(t, s, 4)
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
	deliverControl(s.qpackDecoderReceiveStream.Stream, httpHex("84"))
	// Deliver the response first to force a blocked section. The decoder
	// stream acknowledgement must wait for the peer's encoder stream.
	o4.deliver(httpHex("01040280d910"))
	if !st.BlockedOnDecodingHeaders() || o4.block != nil {
		t.Fatal("response did not block", s.Err())
	}
	s.Decoder.FlushDecoderStream()
	check(decoder.Bytes(), nil, "")
	deliverControl(s.qpackEncoderReceiveStream.Stream, httpHex("6eac72486aa6593eab2ad616ba3d7f0131"))
	if st.BlockedOnDecodingHeaders() || o4.unblocked != 1 || o4.block == nil {
		t.Fatal("response did not unblock", s.Err())
	}
	s.Decoder.FlushDecoderStream()
	check(decoder.Bytes(), nil, "0384")
	if !reflect.DeepEqual(decoder.writeSizes, []int{1, 1}) || !reflect.DeepEqual(decoder.batchEnds, []int{2}) {
		t.Fatalf("decoder fragments %v, batches %v", decoder.writeSizes, decoder.batchEnds)
	}
	decoder.Reset()
	var o8 headerObserver
	next := o8.newStream(t, s, 8)
	checkPriority(next, defaultTunnel, "800f0700020869")
	connect.Insert("padding", "&<(!>+@)?;!@?@&,XXXXXXXXXXXX")
	check(writeHeaders(next, connect), nil, "01080700cf8580838281")
	check(encoder.Bytes(), nil, "831c263c28213e2b40293f3b21403f40262c585858585858585858585858")
	deliverControl(s.qpackDecoderReceiveStream.Stream, httpHex("88"))
	st.Reset(StreamCancelled)
	s.Decoder.FlushDecoderStream()
	check(decoder.Bytes(), nil, "44")
	decoder.Reset()
	deliverControl(s.qpackDecoderReceiveStream.Stream, httpHex("44"))
	o8.deliver(httpHex("01040200d980"))
	s.Decoder.FlushDecoderStream()
	check(decoder.Bytes(), nil, "88")
	if !reflect.DeepEqual(headerblock.Consolidated(o.block), headerblock.Consolidated(o4.block)) || !reflect.DeepEqual(headerblock.Consolidated(o.block), headerblock.Consolidated(o8.block)) {
		t.Fatal("decoded response headers differ across QPACK contexts")
	}
}

func TestControlStreamOwnsSettings(t *testing.T) {
	var commands capturedStream
	settings := SettingsFrame{SettingsQpackBlockedStreams: 100}
	control := newSendControlStream(&commands, settings, nil)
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
	observer.newStream(t, s, 0)
	// A SETTINGS frame cannot appear on a request stream.
	observer.deliver([]byte{byte(Settings), 0})
	first, ok := s.Err().(*ConnectionError)
	if !ok || first.internal != qHTTPFrameUnexpectedOnSPDYStream || first.Reason != "Settings frame received on data stream" {
		t.Fatalf("wrong request stream error: %v", first)
	}
	control := newReceiveControlStream(newPendingStream(3, s.Session), s)
	// A second decoder can still issue a callback before the packet loop
	// observes the close. It must not replace the original transport reason.
	control.decoder.raiseError(qHTTPFrameError, "second error")
	if s.Err() != first || control.decoder.ErrorCode() != qHTTPFrameError {
		t.Fatalf("subsequent control error replaced the close reason: %v", s.Err())
	}
}

func TestZeroRTTRejectionWithoutALPS(t *testing.T) {
	settings := SerializeSettingsFrame(SettingsFrame{SettingsMaxFieldSectionSize: 512})
	for _, rejected := range []bool{false, true} {
		s := newTestSpdySession(1 << 18)
		s.useTestTransport(t)
		s.encryptionLevel = earlyData
		if !s.ResumeApplicationState(settings) {
			t.Fatal("failed to restore cached SETTINGS")
		}
		if rejected {
			s.onZeroRTTRejected()
		}
		// No ALPS extension. Omission of the cached limit in SETTINGS is
		// only permitted when the peer rejected early data.
		if accepted := s.OnSettingsFrame(SettingsFrame{}); accepted != rejected {
			t.Fatalf("rejected=%t, accepted SETTINGS=%t, error=%v", rejected, accepted, s.Err())
		}
		if frame, ok := s.Err().(*ConnectionError); !rejected && (!ok || frame.internal != HTTPZeroRTTResumptionSettingsMismatch) {
			t.Fatalf("wrong resumption error: %v", s.Err())
		}
	}
	// The ALPS callback must also preserve a rejection already reported
	// by TLS. A reduced limit uses a different error code.
	s := newTestSpdySession(1 << 18)
	s.useTestTransport(t)
	s.encryptionLevel = earlyData
	if !s.ResumeApplicationState(settings) {
		t.Fatal("failed to restore cached SETTINGS")
	}
	s.onZeroRTTRejected()
	reduced := SerializeSettingsFrame(SettingsFrame{SettingsMaxFieldSectionSize: 511})
	detail := s.OnAlpsData(reduced)
	if frame, ok := s.Err().(*ConnectionError); detail != "error parsing setting" || !ok || frame.internal != HTTPZeroRTTRejectionSettingsMismatch {
		t.Fatalf("ALPS: %q, error=%v", detail, s.Err())
	}
}
