package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// Packet fixtures run synchronously. Tests with a running network sequence
// submit their operations in the same way as a client of the transport.
func (s *Session) onTestSequence(task func()) {
	if s.pool == nil || s.pool.Runner == nil {
		task()
		return
	}
	if !s.pool.Runner.Call(task) {
		panic("test used a stopped session runner")
	}
}

func testResult[T any](s *Session, task func() T) (result T) {
	s.onTestSequence(func() { result = task() })
	return
}

func (s *Session) Close() error {
	s.onTestSequence(func() {
		s.RequestClose(uint32(qNoError), "Connection closed by application")
	})
	<-s.done
	return nil
}

// Fixture for authenticated packet and stream processing. The two peers
// share a fixed test key, so the normal creator and framer run in both
// directions. RFC vectors exercise the separate client and server keys.
func activeTestSession(t *testing.T) *Session {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	s, err := newSession(a, nil, SessionKey{}, false, testClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	s.replaceInitialServerConnectionID("")
	s.supportKeyUpdateForConnection = true
	s.framer.setKeyUpdateSupportForConnection(true)
	s.framer.discard(initial)
	s.cryptoStream.getCipher = func() *ssl.Cipher { return testAES128 }
	s.cryptoStream.tlsHandshaker.setWriteSecret(application, testAES128, make([]byte, 32))
	if s.err != nil {
		t.Fatal(s.err)
	}

	if !testQUICMethod.SetReadSecret(s.cryptoStream.SSL, boringEncryptionLevel(application), testAES128, make([]byte, 32)) {
		t.Fatal("SetReadSecret failed")
	}
	s.config().initialMaxStreamDataBytesOutgoingBidirectional.setReceivedValue(6 << 20)
	s.config().initialMaxStreamDataBytesUnidirectional.setReceivedValue(6 << 20)
	s.flowController.sendWindowOffset = 15 << 20
	s.isConfigured = true
	s.cryptoStream.encryptionEstablished = true
	s.cryptoStream.state = handshakeConfirmed
	s.sentPacketManager.handshakeFinished = true
	s.setNetworkTimeouts(infiniteDuration, s.config().idleNetworkTimeout())
	s.silentIdleTimeout = true
	return s
}

// Transport tests can install a stream with a fixed ID without requesting
// an outgoing ID or running the Chromium client admission checks.
func (s *Session) createStream(id uint32) *Stream {
	st := newStream(id, s, false)
	s.activateStream(st)
	return st
}

func TestChromiumStreamCreation(t *testing.T) {
	s := activeTestSession(t)
	s.onStreamFrame(quicFrame{typ: frameStream, id: invalidStreamID}, s.stats.start)
	if s.err == nil || s.numTotalStreams != 0 {
		t.Fatal("reserved stream ID reached admission", s.err)
	}
	for _, id := range []uint32{0, 1, 2} {
		s := activeTestSession(t)
		s.framer.currentFrameType = fStream | 7
		stream := s.createIncomingStream(id)
		ce, ok := s.err.(*ConnectionError)
		if stream != nil || !ok || ce.internal != qInvalidStreamID || ce.FrameType != fStream|7 ||
			ce.Reason != "Server created non write unidirectional stream" || s.numTotalStreams != 0 {
			t.Fatal("invalid incoming stream", id, stream, s.err)
		}
	}
	s = activeTestSession(t)
	in := s.createIncomingStream(3)
	if s.err != nil || in == nil || in != s.streamMap[3] || !in.writeSideClosed || s.numTotalStreams != 1 {
		t.Fatal("incoming stream", in, s.err)
	}
	s.ietfStreamIDManager.bidirectional.outgoingMaxStreams = 1
	request := newTestStreamRequest()
	if err := s.TryCreateStream(request); err != nil || request.stream == nil || request.stream != s.streamMap[0] || s.NumPendingStreamRequests() != 0 || s.numTotalStreams != 2 {
		t.Fatal("outgoing stream", request.stream, err)
	}
	select {
	case <-request.done:
		t.Fatal("synchronous admission invoked the callback")
	default:
	}
	if st := s.getOrCreateStream(3); s.err != nil || st != in || s.numTotalStreams != 2 {
		t.Fatal("existing stream counted twice", st, s.err)
	}
	s.closeWithError(net.ErrClosed, true)
	if st := s.createIncomingStream(1); st != nil || s.err != net.ErrClosed {
		t.Fatal("checked stream direction after disconnect", st, s.err)
	}
	s.tearDownLocalConnectionState()
	if !s.goingAway || s.numTotalStreams != 2 {
		t.Fatal("closed session", s.goingAway, s.numTotalStreams)
	}
}

func peerPacket(t *testing.T, s *Session, pn uint64, frames ...quicFrame) []byte {
	t.Helper()
	h := packetHeader{form: ietfShortHeaderPacket, destinationConnectionIDIncluded: connectionIDPresent, sourceConnectionIDIncluded: connectionIDAbsent, packetNumber: pn, packetNumberLength: 2}
	wire, ok := s.framer.buildTestPacket(make([]byte, maxIncomingPacketSize), &h, frames, s.framer.decrypter[application], s.framer.currentKeyPhaseBit)
	if !ok {
		t.Fatal("peer packet serialization")
	}
	return wire
}

func TestMaxStreamsAcknowledgementReleasesUnidirectionalCreditFirst(t *testing.T) {
	s := activeTestSession(t)
	m := &s.controlFrameManager
	m.writeOrBufferMaxStreams(1, false)
	m.writeOrBufferMaxStreams(1, true)
	for i := 0; i < 2; i++ {
		f, ok := m.nextFrame()
		if !ok {
			t.Fatal("missing MAX_STREAMS")
		}
		m.onControlFrameSent(f)
	}
	for _, idManager := range []*streamIDManager{&s.ietfStreamIDManager.bidirectional, &s.ietfStreamIDManager.unidirectional} {
		idManager.incomingStreamCount = idManager.incomingAdvertisedMaxStreams
		idManager.incomingActualMaxStreams++
	}
	first := quicFrame{typ: frameMaxStreams, controlID: 1}
	if !s.onFrameAcked(first, 0, s.stats.start, false) {
		t.Fatal("initial MAX_STREAMS not acknowledged")
	}
	f, ok := m.nextFrame()
	if !ok || f.typ != frameMaxStreams || !f.unidirectional || f.streamCount != s.ietfStreamIDManager.unidirectional.incomingActualMaxStreams ||
		s.ietfStreamIDManager.bidirectional.incomingAdvertisedMaxStreams == s.ietfStreamIDManager.bidirectional.incomingActualMaxStreams {
		t.Fatal("single free slot must go to unidirectional credit first")
	}
}

type testSessionHandle struct {
	closed int
}

func (h *testSessionHandle) OnSessionClosed() { h.closed++ }

func TestSessionHandleLifetime(t *testing.T) {
	s := new(Session)
	var active, released, late testSessionHandle
	s.AddHandle(&active)
	s.AddHandle(&released)
	s.RemoveHandle(&released)
	if len(s.handles) != 1 {
		t.Fatal("session retained a released handle")
	}
	s.goingAway = true
	s.AddHandle(&late)
	if late.closed != 1 || active.closed != 0 {
		t.Fatal("going away must reject only new handles")
	}
	s.CloseAllHandles()
	s.CloseAllHandles()
	if active.closed != 1 || released.closed != 0 || late.closed != 1 || len(s.handles) != 0 {
		t.Fatalf("close counts (active, released, late) = %d, %d, %d, registered = %d", active.closed, released.closed, late.closed, len(s.handles))
	}
}

func TestStreamRequestFIFO(t *testing.T) {
	s := activeTestSession(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	type result struct {
		st  *Stream
		err error
	}
	var pending []chan result
	for i := 0; i < 17; i++ {
		queued := make(chan struct{})
		ch := make(chan result, 1)
		c, abort := context.WithCancel(ctx)
		defer abort()
		go func() {
			st, err := s.OpenStreamQueued(c, func() { s.Err(); close(queued) })
			ch <- result{st, err}
		}()
		select {
		case <-queued:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if i%3 == 1 {
			abort()
			if v := <-ch; v.err != context.Canceled || v.st != nil {
				t.Fatal("uncancelled request", v)
			}
		} else {
			pending = append(pending, ch)
		}
	}
	for i, ch := range pending {
		if i%3 == 0 {
			s.onMaxStreamsFrame(quicFrame{typ: frameMaxStreams, streamCount: uint32(i + 3)})
		}
		v := <-ch
		if v.err != nil || v.st.ID() != uint64(4*i) {
			t.Fatalf("request %d: %+v", i, v)
		}
	}
	if s.streamRequests.Len() != 0 {
		t.Fatal("retained request")
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	called := 0
	if _, err := s.OpenStreamQueued(canceled, func() { called++ }); err != context.Canceled || called != 1 {
		t.Fatal("cancel before queue")
	}
}

func TestStreamCancellationWithBufferedData(t *testing.T) {
	s := activeTestSession(t)
	s.onMaxStreamsFrame(quicFrame{typ: frameMaxStreams, streamCount: 1})
	st, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st.WriteOrBufferData(make([]byte, bufferedDataThreshold), false)
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	st.CancelRead(0x101)
	var se *StreamError
	if _, err = st.peekTestRegion(0); !errors.As(err, &se) || se.Code != 0x101 || se.Remote {
		t.Fatal(err)
	}
	st.CancelWrite(0x102)
	// QuicStream has one stream_error_. The two wire frames must retain
	// their respective application codes after the second cancellation.
	frames := s.controlFrameManager.testFrames()
	if len(frames) != 2 || frames[0].typ != frameStopSending || frames[0].value != 0x101 ||
		frames[1].typ != frameRSTStream || frames[1].value != 0x102 {
		t.Fatalf("cancellation frames: %+v", frames)
	}
	before := st.sendBuffer.streamOffset
	st.WriteOrBufferData([]byte{1}, false)
	if st.sendBuffer.streamOffset != before || !st.rstSent || st.streamError != resetErrorFromIETF(0x102) {
		t.Fatal("write changed cancelled stream", st.streamError)
	}
	if len(s.streamMap) != 0 || len(s.closedStreams) != 1 || s.closedStreams[0] != st {
		t.Fatal("cancelled stream did not move to deferred cleanup")
	}
	s.cleanUpClosedStreams()
	if st.BufferedDataBytes() != 0 || len(s.closedStreams) != 0 {
		t.Fatal("closed stream retained")
	}
	if offset, ok := s.locallyClosedStreamsHighestOffset[0]; !ok || offset != 0 {
		t.Fatal("missing final-offset state")
	}
	s.onFinalByteOffsetReceived(0, 100, time.Now())
	if s.err != nil {
		t.Fatal(s.err)
	}
	if s.flowController.bytesConsumed != 100 || len(s.locallyClosedStreamsHighestOffset) != 0 {
		t.Fatal("connection flow-control leak")
	}
}

func TestStreamFinalOffset(t *testing.T) {
	last := NewStreamFrame(0, true, 4, []byte("tail"))
	open := func() *Stream {
		t.Helper()
		s := activeTestSession(t)
		s.onMaxStreamsFrame(quicFrame{typ: frameMaxStreams, streamCount: 1})
		st, err := s.OpenStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		st.OnStreamFrame(last)
		if s.err != nil || !st.FinReceived() {
			t.Fatal("missing early FIN", s.err)
		}
		return st
	}
	st := open()
	st.OnStreamFrame(NewStreamFrame(0, false, 8, []byte("x")))
	if e, ok := st.session.err.(*ConnectionError); !ok || e.internal != qStreamDataBeyondCloseOffset {
		t.Fatal("accepted data past FIN", st.session.err)
	}
	st = open()
	st.onStreamReset(quicFrame{typ: frameRSTStream, offset: 6})
	if e, ok := st.session.err.(*ConnectionError); !ok || e.internal != qStreamMultipleOffset {
		t.Fatal("accepted changed final offset", st.session.err)
	}
	st = open()
	s := st.session
	st.OnStreamFrame(quicFrame{typ: frameStream, dataLength: 4, data: []byte("head")})
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	st.OnStreamFrame(last)
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	if got := peekTestMessage(t, st, 8); string(got) != "headtail" {
		t.Fatal("wrong stream data", string(got))
	}

	if st.readSideClosed || st.flowController.bytesConsumed != 0 {
		t.Fatal("credited unread HTTP body")
	}
	st.sequencer.MarkConsumed(5)
	st.sequencer.MarkConsumed(3)
	if !st.SequencerClosed() || st.readSideClosed || st.flowController.bytesConsumed != 8 || s.flowController.bytesConsumed != 8 {
		t.Fatal("MarkConsumed should credit the final bytes without closing the read side")
	}
	// A raw stream reader acknowledges the FIN. The proxy leaves its handle attached.
	if _, err := st.peekTestRegion(8); err != io.EOF || !st.readSideClosed {
		t.Fatal("missing FIN after draining the final offset", err)
	}
	st.WriteOrBufferData([]byte("reply"), true)
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	if err := st.testWrite([]byte("more"), false); !errors.Is(err, net.ErrClosed) {
		t.Fatal("write after FIN", err)
	}
	wire := s.quicConnection.captureOnCanWrite(time.Now())
	if s.err != nil || len(wire) == 0 || !st.isZombie() {
		t.Fatal("FIN not outstanding", s.err)
	}
	if err := s.onAckFrame(application, 1, &ackFrame{largestAcked: 1, packets: packetNumberQueue{{1, 2}}}, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(s.streamMap) != 0 || st.isWaitingForAcks() {
		t.Fatal("acknowledged zombie retained")
	}
	st.CancelWrite(0x10c)
	st.ResetWithError(resetErrorFromIETF(0x10c))
	if st.rstSent || st.stopSendingSent || s.controlFrameManager.willingToWrite() {
		t.Fatal("cancel reset a fully acknowledged closed stream")
	}
}

func TestStaticStreamFailures(t *testing.T) {
	for _, v := range []struct {
		typ        quicFrameType
		id         uint32
		streamType uint64
		code       QuicErrorCode
		message    string
	}{
		{frameStream, 3, 0, qInvalidStreamID, "Attempt to close a static stream"},
		{frameRSTStream, 3, 0, qHTTPClosedCriticalStream, "RESET_STREAM received for receive control stream"},
		{frameRSTStream, 7, 2, qHTTPClosedCriticalStream, "RESET_STREAM received for QPACK receive stream"},
		{frameStopSending, 2, 0, qHTTPClosedCriticalStream, "STOP_SENDING received for send control stream"},
		{frameStopSending, 6, 3, qHTTPClosedCriticalStream, "STOP_SENDING received for QPACK send stream"},
	} {
		for _, early := range []bool{true, false} {
			s := activeTestSession(t)
			bad := quicFrame{typ: v.typ, id: v.id, fin: v.typ == frameStream}
			prefix := quicFrame{typ: framePadding, value: 2}
			if s.isIncomingStream(v.id) {
				s.application = &pendingStreamVisitor{}
				prefix = quicFrame{typ: frameStream, id: v.id, dataLength: 1, data: []byte{byte(v.streamType)}}
				bad.offset = 1
			} else {
				initializeTestStreams(s)
			}
			var err error
			if early {
				err = s.receiveTestFrames(t, 1, prefix, bad)
			} else {
				if err = s.receiveTestFrames(t, 1, prefix); err != nil {
					t.Fatal(err)
				}
				err = s.receiveTestFrames(t, 2, bad)
			}

			var e *ConnectionError
			if !errors.As(err, &e) || e.internal != v.code || e.Reason != v.message {
				t.Errorf("%v early=%v got %v", v, early, err)
			}
		}
	}
}

func TestLivenessAndPathChallenge(t *testing.T) {
	s := activeTestSession(t)
	s.onMaxStreamsFrame(quicFrame{typ: frameMaxStreams, streamCount: 3})
	s.sentPacketManager.rttStats.smoothedRTT = 25 * time.Millisecond
	pto := s.sentPacketManager.ptoDelay()
	now := s.idleNetworkDetector.getIdleNetworkDeadline().Add(-3 * pto)
	if s.maybeTestLiveness(now) {
		t.Fatal("unexpected probe at 3 PTOs")
	}
	now = now.Add(time.Microsecond)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	writer.forceWriteBlocked = true
	if !s.maybeTestLiveness(now) || len(writer.pending) != 0 {
		t.Fatal("blocked writer must skip the probe")
	}
	writer.forceWriteBlocked = false
	s.livenessTestingInProgress = s.maybeTestLiveness(now)
	if !s.livenessTestingInProgress || len(writer.pending) != 1 {
		t.Fatal("no probe")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	queued := make(chan struct{})
	stream := make(chan *Stream, 1)
	go func() { st, _ := s.OpenStreamQueued(ctx, func() { close(queued) }); stream <- st }()
	<-queued
	if s.controlFrameManager.controlFrames.Size() != 0 {
		t.Fatal("STREAMS_BLOCKED while probing")
	}
	wire := <-writer.pending
	if len(wire) != s.maxPacketLength() {
		t.Fatal("probe", len(wire))
	}
	if err := writer.onWriteComplete(datagramWrite{n: len(wire)}); err != nil {
		t.Fatal(err)
	}
	peer := testPeerFramer(s.framer)
	_, plain, _ := readPacket(t, peer, wire)
	if len(plain) < 9 || plain[0] != byte(fPathChallenge) || !bytes.Equal(plain[9:], make([]byte, len(plain)-9)) {
		t.Fatal("bad padded probe")
	}
	a, b := []byte("12345678"), []byte("abcdefgh")
	pkt := peerPacket(t, s, 2, quicFrame{typ: framePathChallenge, data: a}, quicFrame{typ: framePathChallenge, data: b})
	fake := bytes.Clone(pkt)
	fake[len(fake)-1] ^= 1
	s.processUDPPacket(s.reader, fake, now, now)
	if s.err != nil || !s.livenessTestingInProgress {
		t.Fatal("unauthenticated probe", s.err)
	}
	s.processUDPPacket(s.reader, pkt, now, now)
	if s.err != nil || s.livenessTestingInProgress || s.stats.numConnectivityProbingReceived != 1 || s.stats.firstDecryptedPacket != 2 || len(writer.pending) != 1 {
		t.Fatal("challenge", s.err)
	}
	if st := <-stream; st == nil || st.ID() != 0 {
		t.Fatal("missing queued stream")
	}
	wire = <-writer.pending
	if len(wire) != s.maxPacketLength() {
		t.Fatal("response", len(wire))
	}
	_, plain, _ = readPacket(t, peer, wire)
	count := 0
	r := newReader(plain)
	err := s.framer.collectIETFFrameData(&r, application, func(f quicFrame) error {
		if f.typ == framePathResponse {
			count++
			if !bytes.Equal(f.data, a) {
				t.Error("wrong response")
			}
		}
		return nil
	})
	if err != nil || count != 1 {
		t.Fatal("missing response", err)
	}
}

func TestPeerConnectionIDs(t *testing.T) {
	s := activeTestSession(t)
	s.peerIssuedCIDManager.initialize("original", 2, testAlarmFactory(), s.onRetireConnectionIDAlarm)
	s.defaultPath.serverConnectionID = "original"
	s.packetCreator.serverConnectionID = "original"
	one := newConnectionIDFrame{sequenceNumber: 1, connectionID: "one"}
	two := newConnectionIDFrame{sequenceNumber: 2, retirePriorTo: 2, connectionID: "two", statelessResetToken: [16]byte{3, 4, 5}}
	if code, _, dup := s.peerIssuedCIDManager.onNewConnectionIDFrame(one); dup || code != qNoError {
		t.Fatal(code)
	}
	if code, _, dup := s.peerIssuedCIDManager.onNewConnectionIDFrame(one); !dup || code != qNoError {
		t.Fatal("duplicate", code)
	}
	if code, _, dup := s.peerIssuedCIDManager.onNewConnectionIDFrame(two); dup || code != qNoError {
		t.Fatal(code)
	}
	s.peerIssuedCIDManager.retireConnectionIDAlarm.fire()
	if s.packetCreator.serverConnectionID != "two" || s.controlFrameManager.controlFrames.Size() != 2 || len(s.peerIssuedCIDManager.toBeRetiredConnectionIDData) != 0 {
		t.Fatal("rotation failed")
	}
	if !bytes.Equal(s.defaultPath.statelessResetToken, two.statelessResetToken[:]) {
		t.Fatal("reset token not rotated")
	}
	if code, _, _ := s.peerIssuedCIDManager.onNewConnectionIDFrame(newConnectionIDFrame{sequenceNumber: 3, connectionID: "two"}); code == qNoError {
		t.Fatal("CID reuse")
	}
	pkt := append([]byte{0x42, 0x14, 0x31, 0x53, 0x91}, s.defaultPath.statelessResetToken...)
	s.processUDPPacket(s.reader, pkt, time.Now(), time.Now())
	if s.err == nil || !strings.Contains(s.err.Error(), "stateless reset") {
		t.Fatal(s.err)
	}
}

func TestVersionNegotiation(t *testing.T) {
	for _, v := range []struct {
		wire, versions string
		code           QuicErrorCode
	}{
		{"000000016b3343cf0a0a0a0a", "{RFCv1,RFCv2}", qInvalidVersionNegotiationPacket},
		{"ff00001d51303436", "{draft29,Q046}", qInvalidVersion},
	} {
		s := activeTestSession(t)
		packet := unhex(t, "82000000000000"+v.wire)
		s.processUDPPacket(s.reader, packet[:len(packet)-1], s.stats.start, s.stats.start)
		if s.err != nil {
			t.Fatal("truncated VN", s.err)
		}
		var e *ConnectionError
		s.processUDPPacket(s.reader, packet, s.stats.start, s.stats.start)
		if !errors.As(s.err, &e) || e.internal != v.code || !strings.Contains(e.Reason, v.versions) || !s.silent {
			t.Fatal(s.err)
		}
	}
}

func TestTruncatedAckPacket(t *testing.T) {
	s := activeTestSession(t)
	a := &ackFrame{largestAcked: 600, packets: packetNumberQueue{{1, 2}, {500, 501}, {600, 601}}}
	base := s.packetCreator.prepareTestPacket(application, 2, 0)
	limit := base.packetSize() + authTagSize + s.framer.getIETFAckFrameSize(a) - 1
	p := s.packetCreator.prepareTestPacket(application, 2, limit)
	if !p.addFrame(quicFrame{typ: frameAck, ack: a}, notRetransmission) {
		t.Fatal("ACK did not fit")
	}
	c := coalescedPacket{limit: uint16(limit)}

	if !p.serializePacket(make([]byte, limit), true) || !c.maybeCoalescePacket(&p.packet, c.limit) {
		t.Fatal("cannot add ACK packet")
	}
	p.clearPacket()
	wire := make([]byte, limit)
	n := s.packetCreator.serializeCoalescedPacket(&c, wire)
	if n == 0 || n >= limit {
		t.Fatalf("coalesced packet length=%d", n)
	}
	_, plain, _ := readPacket(t, s.framer, wire[:n])
	r := newReader(plain)
	if err := s.framer.collectIETFFrameData(&r, application, func(f quicFrame) error {
		if f.typ != frameAck || f.ack.packets.min() != 500 || largestAcked(f.ack) != 600 {
			t.Fatal("bad truncated ACK")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

type countedDatagramConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *countedDatagramConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func TestDialCancellationAndWireOwnership(t *testing.T) {
	for _, pre := range []bool{true, false} {
		a, b := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		cfg := testClientConfig()
		if pre {
			cancel()
		} else {
			go func() { b.Read(make([]byte, 1500)); cancel() }()
		}
		result := make(chan error, 1)
		wire := &countedDatagramConn{Conn: a}
		go func() { _, err := dialTestClient(t, ctx, wire, testProxyKey(443), cfg); result <- err }()
		select {
		case err := <-result:
			if err != context.Canceled {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("hung dial")
		}
		if _, err := b.Write([]byte{1}); err == nil {
			t.Fatal("wire still open")
		}
		if got := wire.closes.Load(); got != 1 {
			t.Errorf("pre-canceled %t: socket closed %d times", pre, got)
		}
		b.Close()
		cancel()
	}
}

func TestWriteDrainAndReadReset(t *testing.T) {
	for _, remote := range []bool{false, true} {
		s := activeTestSession(t)
		s.onMaxStreamsFrame(quicFrame{typ: frameMaxStreams, streamCount: 1})
		st, _ := s.OpenStream(context.Background())
		st.WriteOrBufferData([]byte("test"), false)
		if err := st.session.err; err != nil {
			t.Fatal(err)
		}
		var calls int
		st.setTestClientStream(nil, func() {
			calls++
			if st.BufferedDataBytes() != 0 {
				t.Error("OnCanWrite before drain")
			}
		})
		s.quicConnection.captureOnCanWrite(time.Now())
		if s.err != nil {
			t.Fatal(s.err)
		}
		if calls != 1 {
			t.Fatalf("got %d write completions", calls)
		}
		if st.rstReceived || st.stopSendingSent {
			t.Fatal("early reset")
		}
		if remote {
			st.onStreamReset(quicFrame{typ: frameRSTStream, value: 0x106})
			if err := st.session.err; err != nil {
				t.Fatal(err)
			}
		} else {
			st.CancelRead(0x106)
		}
		if !(st.rstReceived || st.stopSendingSent) {
			t.Fatal("missing reset")
		}
	}
}

func TestNaiveProxyMaxPacketSize(t *testing.T) {
	for _, v := range []struct {
		ip   string
		want int
	}{{"127.0.0.1", 1250}, {"::1", 1230}, {"::ffff:192.0.2.1", 1250}} {
		c := initializeQuicConfig()
		session := activeTestSession(t)
		session.adjustPacketLengthForLocalAddress(&net.UDPAddr{IP: net.ParseIP(v.ip), Port: 443})
		if session.maxPacketLength() != v.want {
			t.Fatalf("address %v max packet length %d", v.ip, session.maxPacketLength())
		}
		params, err := ParseTransportParameters(IsServer, []byte{3, 2, 0x44, 0xb0})
		if err != nil {
			t.Fatal(err)
		}
		if code, details := c.processTransportParameters(params, true); code != qNoError {
			t.Fatal(code, details)
		}
		session.savedConfig = newSavedConfig(c)
		session.setFromConfig(&c)
		if err := session.err; err != nil {
			t.Fatal(err)
		}
		if session.maxPacketLength() != 1200 {
			t.Fatal("ignored peer maximum")
		}
	}
}

func TestSessionCloseReleasesBuffers(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	wrote := make(chan struct{}, 1)
	wire := writeHookConn{Conn: a, write: func(data []byte) (int, error) {
		select {
		case wrote <- struct{}{}:
		default:
		}
		return len(data), nil
	}}
	cfg := testClientConfig()
	s, err := newSession(wire, newRunningSessionPool(t), testProxyKey(443), false, cfg)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestStreams(s)
	payload := bytes.Repeat([]byte("pending"), 32000)
	s.config().initialMaxStreamDataBytesOutgoingBidirectional.setReceivedValue(6 << 20)
	s.flowController.sendWindowOffset = 15 << 20
	st, next := s.createStream(0), s.createStream(4)
	st.OnStreamFrame(quicFrame{typ: frameStream, dataLength: uint16(len(payload)), data: payload, fin: true})
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	view, err := st.peekTestRegion(0)
	if err != nil || len(view) == 0 {
		t.Fatal("missing borrowed view", err)
	}
	for _, stream := range []*Stream{st, next} {
		stream.WriteOrBufferData(payload, false)
		if err := stream.session.err; err != nil {
			t.Fatal(err)
		}
	}

	if !s.writeBlockedStreams.isStreamBlocked(st.id) || !s.writeBlockedStreams.isStreamBlocked(next.id) {
		t.Fatal("missing blocked list")
	}
	s.controlFrameManager.writeOrBufferWindowUpdate(invalidStreamID, 1<<20)
	end := s.ScopedPacketFlusher()
	testStaticStreams(s)[0].WriteOrBufferData(payload, false)
	if s.err != nil {
		t.Fatal(s.err)
	}
	// Cleanup is a session alarm. No packet read, write or handshake has
	// started yet, and the closing task still owns the stream.
	closed := testResult(s, func() *Stream {
		st := s.createStream(8)
		st.setTestClientStream(nil, nil)
		st.finSent, st.finReceived = true, true
		st.frameHandler().CloseReadSide()
		st.closeWriteSide()
		if len(s.closedStreams) != 1 || st.ClientStream() == nil {
			t.Error("cleanup ran during stream closure")
		}
		return st
	})
	if !testResult(s, func() bool { return len(s.closedStreams) == 0 && closed.ClientStream() == nil }) {
		t.Error("detached stream was waiting for packet I/O")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.startCryptoConnect(ctx)
	select {
	case <-wrote:
	case <-time.After(3 * time.Second):
		t.Fatal("missing initial datagram")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	end()
	if st.rstReceived || st.stopSendingSent {
		t.Fatal("connection closure reported a RESET_STREAM")
	}
	if s.streamMap != nil || s.writeBlockedStreams.numBlockedStreams() != 0 || s.packetCreator.flusherAttached || s.controlFrameManager.controlFrames.Capacity() != 0 || s.sentPacketManager.unackedPackets.packets.Capacity() != 0 {
		t.Fatal("retained session queues")
	}
	if s.reader != nil || s.cryptoStream.SSL != nil || s.closeWatchdog != nil || s.cryptoStream.substreams[initialData].sendBuffer.intervalDeque.container.Capacity() != 0 || s.framer.encrypter[initial] != nil {
		t.Fatal("retained socket or handshake state")
	}
	if s.writeBlockedStreams.priorityWriteScheduler.streamInfos != nil || st.sequencer.bufferedFrames.blocks != nil || st.sendBuffer.intervalDeque.container.Capacity() != 0 || next.sendBuffer.intervalDeque.container.Capacity() != 0 || st.BufferedDataBytes() != 0 {
		t.Fatal("retained stream data")
	}
	if !bytes.Equal(view, payload[:len(view)]) {
		t.Fatal("borrowed view overwritten")
	}
	st.sequencer.MarkConsumed(uint64(len(view)))
	if data, err := st.peekTestRegion(0); len(data) != 0 || err != s.Err() {
		t.Fatal("missing connection error after unread FIN", data, err)
	}
	if err := st.testWrite([]byte{1}, false); err != s.Err() {
		t.Fatal("drain should fail after discard", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal("second close", err)
	}
}

func (s *Session) OpenStream(ctx context.Context) (*Stream, error) {
	return s.OpenStreamQueued(ctx, nil)
}

// Direct transport tests have no HTTP/3 session handle.
type testStreamRequest struct {
	stream *Stream
	err    error
	done   chan struct{}
}

func newTestStreamRequest() *testStreamRequest {
	return &testStreamRequest{done: make(chan struct{})}
}

func (r *testStreamRequest) SetStream(stream *Stream) {
	r.stream = stream
}

func (r *testStreamRequest) OnRequestCompleteSuccess(stream *Stream) {
	r.stream = stream
	close(r.done)
}

func (r *testStreamRequest) OnRequestCompleteFailure(err error) {
	r.err = err
	close(r.done)
}

func (r *testStreamRequest) wait(ctx context.Context, s *Session) (*Stream, error) {
	select {
	case <-r.done:
		return r.stream, r.err
	case <-ctx.Done():
		cancelled := testResult(s, func() bool { return s.CancelRequest(r) })
		if cancelled {
			return nil, ctx.Err()
		}
		// A grant already removed from the queue owns completion.
		<-r.done
		return r.stream, r.err
	}
}

func (s *Session) OpenStreamQueued(ctx context.Context, onQueued func()) (*Stream, error) {
	request := newTestStreamRequest()
	rv := ctx.Err()
	if rv == nil {
		s.onTestSequence(func() { rv = s.TryCreateStream(request) })
	}
	if rv != nil && onQueued != nil {
		onQueued()
	}
	if rv == base.ERR_IO_PENDING {
		return request.wait(ctx, s)
	}
	return request.stream, rv
}

func TestSessionInitialization(t *testing.T) {
	var s Session
	r, err := NewQuicheRandom(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.quicConnection.initialize(r, "12345678", time.Now()); err != nil {
		t.Fatal(err)
	}
	u := &s.sentPacketManager.unackedPackets
	if s.framer.visitor != &s.quicConnection || s.visitor != nil || s.framer.dataProducer != nil ||
		u.sessionNotifier != nil || u.packets.Capacity() != 0 || s.framer.encrypter[initial] == nil || s.framer.decrypter[initial] == nil {
		t.Fatal("unexpected connection constructor state")
	}
	config := initializeQuicConfig()
	uni := config.maxUnidirectionalStreams.sendValue
	s.constructSession(&config, expectedUnidirectionalStaticStreams)
	if s.controlFrameManager.delegate != &s || config.maxUnidirectionalStreams.sendValue != uni || s.config().maxUnidirectionalStreams.sendValue != uni+expectedUnidirectionalStaticStreams {
		t.Fatal("session construction omitted static streams or the control frame manager")
	}
	if err := s.Initialize(nil); err != nil {
		t.Fatal(err)
	}
	if s.visitor != &s || s.framer.dataProducer != &s || u.sessionNotifier != &s ||
		u.packets.Capacity() != 64 || !u.packets.Empty() || s.maxUndecryptablePackets != s.config().maxUndecryptablePackets {
		t.Fatal("session initialization did not bind its connection")
	}
	for n := uint64(1); n <= 64; n++ {
		s.sentPacketManager.sendTestPacket(n, initial, s.stats.start, 1200, nil, false)
	}
	if u.packets.Capacity() != 64 || u.packets.Size() != 64 || u.largestSentPacket != 64 {
		t.Fatal("initial packet capacity", u.packets.Capacity(), u.packets.Size(), u.largestSentPacket)
	}
}

// Start the real handshake on the owning sequence. A test can inspect
// early data while a confirmation-required attempt is still pending.
func (s *Session) startCryptoConnect(ctx context.Context) <-chan error {
	result := make(chan error, 1)
	done := func(rv error) {
		if rv == nil && s.requireConfirmation && !s.OneRTTKeysAvailable() {
			rv = errors.New("CryptoConnect completed before 1-RTT keys were available")
		}
		result <- rv
	}
	s.pool.Runner.Call(func() {
		if rv := s.CryptoConnect(ctx, done); rv != base.ERR_IO_PENDING {
			done(rv)
		}
	})
	return result
}

func TestPerformActionOnActiveStreams(t *testing.T) {
	first, second := new(Stream), new(Stream)
	s := Session{streamMap: map[uint32]*Stream{
		0: first, 4: second, 2: {isStatic: true},
		12: {readSideClosed: true, writeSideClosed: true, finOutstanding: true},
	}}
	count := 0
	s.PerformActionOnActiveStreams(func(*Stream) bool {
		count++
		return false
	})
	if count != 1 {
		t.Fatalf("action ran %d times after early exit", count)
	}
	seen := make(map[*Stream]int)
	s.PerformActionOnActiveStreams(func(stream *Stream) bool {
		delete(s.streamMap, 0)
		delete(s.streamMap, 4)
		s.streamMap[8] = new(Stream)
		seen[stream]++
		return true
	})
	if len(seen) != 2 || seen[first] != 1 || seen[second] != 1 {
		t.Fatal("callbacks must run once per stream active at entry")
	}
}
