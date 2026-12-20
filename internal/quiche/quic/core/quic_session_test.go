package core

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
)

// Fixture for authenticated packet and stream processing. The two peers
// share a fixed test key, so the normal creator and framer run in both
// directions. RFC vectors exercise the separate client and server keys.
func activeTestSession(t *testing.T) *Session {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	s, err := newSession(a, nil, quic.SessionKey{}, false, testClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	s.replaceInitialServerConnectionID("")
	s.supportKeyUpdateForConnection = true
	s.framer.setKeyUpdateSupportForConnection(true)
	s.framer.discard(initial)
	if err = s.cryptoStream.setWriteSecret(application, tlsAES128GCMSHA256, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}

	if err = s.cryptoStream.SetReadSecret(boringLevel(application), tlsAES128GCMSHA256, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	s.config().initialMaxStreamDataBytesOutgoingBidirectional.setReceivedValue(6 << 20)
	s.config().initialMaxStreamDataBytesUnidirectional.setReceivedValue(6 << 20)
	s.flowController.sendWindowOffset = 15 << 20
	s.isConfigured = true
	s.cryptoStream.encryptionEstablished = true
	s.cryptoStream.state = handshakeConfirmed
	s.sent.handshakeFinished = true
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
	if err := s.onStreamFrame(quicFrame{typ: fStream, id: invalidStreamID}, s.start); err == nil || s.numTotalStreams != 0 {
		t.Fatal("reserved stream ID reached admission", err)
	}
	s.framer.currentFrameType = fStream | 7
	for _, id := range []uint32{0, 1, 2} {
		stream, err := s.createIncomingStream(id)
		ce, ok := err.(*ConnectionError)
		if stream != nil || !ok || ce.internal != qInvalidStreamID || ce.FrameType != fStream|7 ||
			ce.Reason != "Server created non write unidirectional stream" || s.numTotalStreams != 0 {
			t.Fatal("invalid incoming stream", id, stream, err)
		}
	}
	s.framer.currentFrameType = 0
	in, err := s.createIncomingStream(3)
	if err != nil || in == nil || in != s.streamMap[3] || !in.writeSideClosed || s.numTotalStreams != 1 {
		t.Fatal("incoming stream", in, err)
	}
	s.ietfStreamIDManager.bidirectional.outgoingMaxStreams = 1
	request := &StreamRequest{PostComplete: func(*Stream, error) { t.Error("unexpected asynchronous completion") }}
	if stream, err := s.TryCreateStream(request); err != nil || stream == nil || stream != s.streamMap[0] || s.NumPendingStreamRequests() != 0 || s.numTotalStreams != 2 {
		t.Fatal("outgoing stream", stream, err)
	}
	if st, err := s.getOrCreateStream(3, fStream); err != nil || st != in || s.numTotalStreams != 2 {
		t.Fatal("existing stream counted twice", st, err)
	}
	s.fail(net.ErrClosed, true)
	if st, err := s.createIncomingStream(1); st != nil || err != nil {
		t.Fatal("checked stream direction after disconnect", st, err)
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
	first := frameRecord{typ: fMaxStreamsBidirectional, controlID: 1}
	if !s.onFrameAcked(application, first, 0, s.start, false) {
		t.Fatal("initial MAX_STREAMS not acknowledged")
	}
	f, ok := m.nextFrame()
	if !ok || f.typ != fMaxStreamsUnidirectional || f.streamCount != s.ietfStreamIDManager.unidirectional.incomingActualMaxStreams ||
		s.ietfStreamIDManager.bidirectional.incomingAdvertisedMaxStreams == s.ietfStreamIDManager.bidirectional.incomingActualMaxStreams {
		t.Fatal("single free slot must go to unidirectional credit first")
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
			s.mu.Lock()
			s.onMaxStreamsFrame(quicFrame{typ: fMaxStreamsBidirectional, streamCount: uint32(i + 3)})
			s.mu.Unlock()
		}
		v := <-ch
		if v.err != nil || v.st.ID() != uint64(4*i) {
			t.Fatalf("request %d: %+v", i, v)
		}
	}
	if len(s.streamRequests) != 0 {
		t.Fatal("retained request")
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	called := 0
	if _, err := s.OpenStreamQueued(canceled, func() { called++ }); err != context.Canceled || called != 1 {
		t.Fatal("cancel before queue")
	}
}

func TestStreamBlockingDeadlines(t *testing.T) {
	s := activeTestSession(t)
	s.onMaxStreamsFrame(quicFrame{typ: fMaxStreamsBidirectional, streamCount: 1})
	st, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err = st.WriteOrBufferData(make([]byte, bufferedDataThreshold), false); err != nil {
		t.Fatal(err)
	}
	read, write := make(chan error, 1), make(chan error, 1)
	start := func() {
		go func() { _, err := st.Read(make([]byte, 1)); read <- err }()
		go func() { _, err := st.Write([]byte{1}); write <- err }()
		until := time.Now().Add(time.Second)
		for {
			s.mu.Lock()
			ready := st.readReady != nil && st.writeReady != nil
			s.mu.Unlock()
			if ready {
				break
			}
			if time.Now().After(until) {
				t.Fatal("readers and writers did not block")
			}
			runtime.Gosched()
		}
	}
	start()
	if err = st.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = <-read; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if err = <-write; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if err = st.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	start()
	st.CancelRead(0x101)
	st.CancelWrite(0x102)
	var se *StreamError
	if err = <-read; !errors.As(err, &se) || se.Code != 0x101 || se.Remote {
		t.Fatal(err)
	}
	if err = <-write; !errors.As(err, &se) || se.Code != 0x102 || se.Remote {
		t.Fatal(err)
	}
	if st.BufferedDataBytes() != 0 || len(s.streamMap) != 0 {
		t.Fatal("closed stream retained")
	}
	if offset, ok := s.locallyClosedStreamsHighestOffset[0]; !ok || offset != 0 {
		t.Fatal("missing final-offset state")
	}
	if err = s.onFinalByteOffsetReceived(0, 100, time.Now()); err != nil {
		t.Fatal(err)
	}
	if s.flowController.bytesConsumed != 100 || len(s.locallyClosedStreamsHighestOffset) != 0 {
		t.Fatal("connection flow-control leak")
	}
}

func TestStreamFinalOffset(t *testing.T) {
	s := activeTestSession(t)
	s.onMaxStreamsFrame(quicFrame{typ: fMaxStreamsBidirectional, streamCount: 1})
	st, _ := s.OpenStream(context.Background())
	last := quicFrame{typ: fStream, offset: 4, dataLength: 4, data: []byte("tail"), fin: true}
	if err := st.onStreamFrame(last); err != nil {
		t.Fatal(err)
	}
	if !st.ReadState().FinReceived {
		t.Fatal("missing early FIN")
	}
	if err := st.onStreamFrame(quicFrame{typ: fStream, offset: 8, dataLength: 1, data: []byte("x")}); err == nil {
		t.Fatal("accepted data past FIN")
	}
	if err := st.onStreamReset(quicFrame{typ: fRSTStream, offset: 6}); err == nil {
		t.Fatal("accepted changed final offset")
	}
	st.rstReceived = false
	if err := st.onStreamFrame(quicFrame{typ: fStream, dataLength: 4, data: []byte("head")}); err != nil {
		t.Fatal(err)
	}
	if err := st.onStreamFrame(last); err != nil {
		t.Fatal(err)
	}
	if got := peekTestMessage(t, st, 8); string(got) != "headtail" {
		t.Fatal("wrong stream data", string(got))
	}

	if st.readSideClosed || st.flowController.bytesConsumed != 0 {
		t.Fatal("credited unread HTTP body")
	}
	st.MarkConsumed(5)
	st.MarkConsumed(3)
	if !st.readSideClosed || st.flowController.bytesConsumed != 8 || s.flowController.bytesConsumed != 8 {
		t.Fatal("missing consumed bytes")
	}
	if err := st.WriteOrBufferData([]byte("reply"), true); err != nil {
		t.Fatal(err)
	}
	if err := st.WriteOrBufferData([]byte("more"), false); !errors.Is(err, net.ErrClosed) {
		t.Fatal("write after FIN", err)
	}
	wire, err := s.quicConnection.onCanWrite(make([]byte, maxOutgoingPacketSize), time.Now())
	if err != nil || len(wire) == 0 || !st.isZombie() {
		t.Fatal("FIN not outstanding", err)
	}
	if err := s.onAckFrame(application, 1, &ackFrame{largestAcked: 1, packets: packetNumberQueue{{1, 2}}}, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(s.streamMap) != 0 || st.isWaitingForAcks() {
		t.Fatal("acknowledged zombie retained")
	}
	st.CancelWrite(0x10c)
	st.Reset(0x10c)
	if st.rstSent || st.stopSendingSent || s.controlFrameManager.willingToWrite() {
		t.Fatal("cancel reset a fully acknowledged closed stream")
	}
}

func TestStaticStreamFailures(t *testing.T) {
	for _, v := range []struct {
		typ        uint64
		id         uint32
		streamType uint64
		code       quicErrorCode
		message    string
	}{
		{fStream, 3, 0, qInvalidStreamID, "Attempt to close a static stream"},
		{fRSTStream, 3, 0, qHTTPClosedCriticalStream, "RESET_STREAM received for receive control stream"},
		{fRSTStream, 7, 2, qHTTPClosedCriticalStream, "RESET_STREAM received for QPACK receive stream"},
		{fStopSending, 2, 0, qHTTPClosedCriticalStream, "STOP_SENDING received for send control stream"},
		{fStopSending, 6, 3, qHTTPClosedCriticalStream, "STOP_SENDING received for QPACK send stream"},
	} {
		for _, early := range []bool{true, false} {
			s := activeTestSession(t)
			bad := quicFrame{typ: v.typ, id: v.id, fin: v.typ == fStream}
			prefix := quicFrame{typ: fPadding, value: 2}
			if s.isIncomingStream(v.id) {
				s.application = &pendingStreamVisitor{}
				prefix = quicFrame{typ: fStream, id: v.id, dataLength: 1, data: []byte{byte(v.streamType)}}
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
	s.onMaxStreamsFrame(quicFrame{typ: fMaxStreamsBidirectional, streamCount: 3})
	s.sent.rtt.smoothed = 25 * time.Millisecond
	pto := s.sent.ptoDelay()
	now := s.idleNetworkDetector.getIdleNetworkDeadline().Add(-3 * pto)
	if s.maybeTestLiveness(now) {
		t.Fatal("unexpected probe at 3 PTOs")
	}
	now = now.Add(time.Microsecond)
	s.livenessTesting = s.maybeTestLiveness(now)
	if !s.livenessTesting {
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
	wire, err := s.quicConnection.onCanWrite(make([]byte, maxOutgoingPacketSize), now)
	if err != nil || len(wire) != s.maxPacketLength() {
		t.Fatal("probe", len(wire), err)
	}
	peer := testPeerFramer(s.framer)
	_, plain, _ := readPacket(t, peer, wire)
	if len(plain) < 9 || plain[0] != byte(fPathChallenge) || !bytes.Equal(plain[9:], make([]byte, len(plain)-9)) {
		t.Fatal("bad padded probe")
	}
	a, b := []byte("12345678"), []byte("abcdefgh")
	pkt := peerPacket(t, s, 2, quicFrame{typ: fPathChallenge, data: a}, quicFrame{typ: fPathChallenge, data: b})
	fake := bytes.Clone(pkt)
	fake[len(fake)-1] ^= 1
	if err := s.processUDPPacket(fake, now, now); err != nil || !s.livenessTesting {
		t.Fatal("unauthenticated probe", err)
	}
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.mu.Lock()
	s.writer = writer
	err = s.processUDPPacket(pkt, now, now)
	s.mu.Unlock()
	if err != nil || s.livenessTesting || s.sent.stats.numConnectivityProbingReceived != 1 || s.sent.stats.firstDecryptedPacket != 2 || len(writer.pending) != 1 {
		t.Fatal("challenge", err)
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
	err = s.framer.collectIETFFrameData(&r, application, func(f quicFrame) error {
		if f.typ == fPathResponse {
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
	s.creator.serverID = "original"
	one := newConnectionIDFrame{sequenceNumber: 1, connectionID: "one"}
	two := newConnectionIDFrame{sequenceNumber: 2, retirePriorTo: 2, connectionID: "two", statelessResetToken: [16]byte{3, 4, 5}}
	if dup, err := s.peerIssuedCIDManager.onNewConnectionIDFrame(one); dup || err != nil {
		t.Fatal(err)
	}
	if dup, err := s.peerIssuedCIDManager.onNewConnectionIDFrame(one); !dup || err != nil {
		t.Fatal("duplicate", err)
	}
	if dup, err := s.peerIssuedCIDManager.onNewConnectionIDFrame(two); dup || err != nil {
		t.Fatal(err)
	}
	s.peerIssuedCIDManager.retireConnectionIDAlarm.fire()
	if s.creator.serverID != "two" || s.controlFrameManager.controlFrames.Size() != 2 || len(s.peerIssuedCIDManager.retiring) != 0 {
		t.Fatal("rotation failed")
	}
	if !bytes.Equal(s.peerResetToken, two.statelessResetToken[:]) {
		t.Fatal("reset token not rotated")
	}
	if _, err := s.peerIssuedCIDManager.onNewConnectionIDFrame(newConnectionIDFrame{sequenceNumber: 3, connectionID: "two"}); err == nil {
		t.Fatal("CID reuse")
	}
	pkt := append([]byte{0x42, 0x14, 0x31, 0x53, 0x91}, s.peerResetToken...)
	if err := s.processUDPPacket(pkt, time.Now(), time.Now()); err == nil || !strings.Contains(err.Error(), "stateless reset") {
		t.Fatal(err)
	}
	var conn quicConnection
	m := &conn.peerIssuedCIDManager
	if err := conn.onNewConnectionIDFrameInner(one); err == nil {
		t.Fatal("NEW_CONNECTION_ID with empty ID")
	}
	m.initialize("original", 2, testAlarmFactory(), func() {})
	m.onNewConnectionIDFrame(one)
	two.retirePriorTo = 0
	if _, err := m.onNewConnectionIDFrame(two); err == nil {
		t.Fatal("exceeded CID limit")
	}
}

func TestVersionNegotiation(t *testing.T) {
	s := activeTestSession(t)
	for _, v := range []struct {
		wire, versions string
		code           quicErrorCode
	}{
		{"000000016b3343cf0a0a0a0a", "{RFCv1,RFCv2}", qInvalidVersionNegotiationPacket},
		{"ff00001d51303436", "{draft29,Q046}", qInvalidVersion},
	} {
		packet := unhex(t, "82000000000000"+v.wire)
		if err := s.processUDPPacket(packet[:len(packet)-1], s.start, s.start); err != nil {
			t.Fatal("truncated VN", err)
		}
		var e *ConnectionError
		err := s.processUDPPacket(packet, s.start, s.start)
		if !errors.As(err, &e) || e.internal != v.code || !strings.Contains(e.Reason, v.versions) || !s.silent {
			t.Fatal(err)
		}
		s.silent = false
	}
}

func TestTruncatedAckPacket(t *testing.T) {
	s := activeTestSession(t)
	a := &ackFrame{largestAcked: 600, packets: packetNumberQueue{{1, 2}, {500, 501}, {600, 601}}}
	base := s.creator.startPacket(application, 2, 0)
	limit := base.packetSize() + authTagSize + s.framer.getIETFAckFrameSize(a) - 1
	p := s.creator.startPacket(application, 2, limit)
	if !p.addFrame(quicFrame{typ: fAck, ack: a}, notRetransmission) {
		t.Fatal("ACK did not fit")
	}
	c := coalescedPacket{limit: uint16(limit)}
	p.packetNumber = s.creator.assignPacketNumber(&p.header)
	if !p.serializePacket(c.getPacketBuffer(p.limit), true) || !c.maybeCoalescePacket(&p, c.limit) {
		t.Fatal("cannot add ACK packet")
	}
	wire, err := s.creator.serializeCoalescedPacket(&c, make([]byte, limit))
	if err != nil || len(wire) >= limit {
		t.Fatal(err)
	}
	_, plain, _ := readPacket(t, s.framer, wire)
	r := newReader(plain)
	if err := s.framer.collectIETFFrameData(&r, application, func(f quicFrame) error {
		if f.typ != fAck || f.ack.packets.min() != 500 || largestAcked(f.ack) != 600 {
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
		cfg := ssl.NewClientContext(ssl.NewNaiveConfigService(), nil).NewQUICCryptoConfig(map[string]struct{}{"proxy.example": {}}).ForServer("proxy.example", 443)
		if pre {
			cancel()
		} else {
			go func() { b.Read(make([]byte, 1500)); cancel() }()
		}
		result := make(chan error, 1)
		wire := &countedDatagramConn{Conn: a}
		go func() { _, err := dialTestClient(t, ctx, wire, cfg); result <- err }()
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
		s.onMaxStreamsFrame(quicFrame{typ: fMaxStreamsBidirectional, streamCount: 1})
		st, _ := s.OpenStream(context.Background())
		if err := st.WriteOrBufferData([]byte("test"), false); err != nil {
			t.Fatal(err)
		}
		if err := st.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := st.WaitForWriteDrain(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		if err := st.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() { result <- st.WaitForWriteDrain() }()
		s.mu.Lock()
		_, err := s.quicConnection.onCanWrite(make([]byte, maxOutgoingPacketSize), time.Now())
		s.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		ch := st.ReadReset()
		select {
		case <-ch:
			t.Fatal("early reset")
		default:
		}
		if remote {
			if err := st.onStreamReset(quicFrame{typ: fRSTStream, value: 0x106}); err != nil {
				t.Fatal(err)
			}
		} else {
			st.CancelRead(0x106)
		}
		select {
		case <-ch:
		default:
			t.Fatal("missing reset")
		}
		if ch != st.ReadReset() {
			t.Fatal("read-reset channel replaced")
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
		params, err := ParseTransportParameters([]byte{3, 2, 0x44, 0xb0}, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.processTransportParameters(params, true); err != nil {
			t.Fatal(err)
		}
		session.savedConfig = newSavedConfig(c)
		if err := session.setFromConfig(&c); err != nil {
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
	cfg := ssl.NewClientContext(ssl.NewNaiveConfigService(), nil).NewQUICCryptoConfig(map[string]struct{}{"proxy.example": {}}).ForServer("proxy.example", 443)
	s, err := newSession(wire, newRunningSessionPool(t), testProxyKey(443), false, cfg)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestStreams(s)
	payload := bytes.Repeat([]byte("pending"), 32000)
	st, next := s.createStream(0), s.createStream(4)
	closed := s.createStream(8)
	closed.ackListener = new(recordingStreamAckListener)
	closed.finSent, closed.finReceived = true, true
	closed.closeReadSide()
	closed.closeWriteSide()
	if len(s.closedStreams) != 1 || closed.ackListener == nil {
		t.Fatal("cleanup ran before the event loop")
	}
	if err := st.onStreamFrame(quicFrame{typ: fStream, dataLength: uint16(len(payload)), data: payload, fin: true}); err != nil {
		t.Fatal(err)
	}
	view, err := st.PeekRegion(0)
	if err != nil || len(view) == 0 {
		t.Fatal("missing borrowed view", err)
	}
	for _, stream := range []*Stream{st, next} {
		if err := stream.WriteOrBufferData(payload, false); err != nil {
			t.Fatal(err)
		}
	}
	s.pauseStreamWrites()
	if !s.writeBlockedStreams.isStreamBlocked(st.id) || !s.writeBlockedStreams.isStreamBlocked(next.id) {
		t.Fatal("missing blocked list")
	}
	s.controlFrameManager.writeOrBufferWindowUpdate(invalidStreamID, 1<<20)
	end := s.ScopedPacketFlusher()
	if err := testStaticStreams(s)[0].WriteOrBufferData(payload, false); err != nil {
		t.Fatal(err)
	}
	writeReady := st.testWriteNotification()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.startCryptoConnect(ctx)
	select {
	case <-wrote:
	case <-time.After(3 * time.Second):
		t.Fatal("missing initial datagram")
	}
	s.mu.Lock()
	released := len(s.closedStreams) == 0 && closed.ackListener == nil
	s.mu.Unlock()
	if !released {
		t.Error("event loop did not release the detached stream")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	end()
	select {
	case <-writeReady:
	default:
		t.Fatal("writer not notified")
	}
	select {
	case <-st.ReadReset():
		t.Fatal("connection closure reported a RESET_STREAM")
	default:
	}
	if s.streamMap != nil || s.writeBlockedStreams.numBlockedStreams() != 0 || s.flusher.direct != nil || s.flusher.depth != 0 || s.controlFrameManager.controlFrames.Capacity() != 0 || s.sent.unacked.packets.Capacity() != 0 {
		t.Fatal("retained session queues")
	}
	if s.reader != nil || s.cryptoStream.QUICConn != nil || s.closeWatchdog != nil || s.cryptoStream.substreams[initialData].sendBuffer.intervalDeque.container.Capacity() != 0 || s.framer.encrypter[initial] != nil {
		t.Fatal("retained socket or handshake state")
	}
	if s.writeBlockedStreams.priorityWriteScheduler.streamInfos != nil || st.sequencer.bufferedFrames.blocks != nil || st.pendingConsumed != 0 || st.sendBuffer.intervalDeque.container.Capacity() != 0 || next.sendBuffer.intervalDeque.container.Capacity() != 0 || st.BufferedDataBytes() != 0 {
		t.Fatal("retained stream data")
	}
	if !bytes.Equal(view, payload[:len(view)]) {
		t.Fatal("borrowed view overwritten")
	}
	st.MarkConsumed(uint64(len(view)))
	if n, err := st.Read(make([]byte, 1)); n != 0 || err != s.Err() {
		t.Fatal("missing connection error after unread FIN", n, err)
	}
	if err := st.WaitForWriteDrain(); err != s.Err() {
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
	StreamRequest
	stream *Stream
	err    error
	done   chan struct{}
}

func newTestStreamRequest() *testStreamRequest {
	r := &testStreamRequest{done: make(chan struct{})}
	r.PostComplete = func(stream *Stream, err error) {
		r.stream, r.err = stream, err
		close(r.done)
	}
	return r
}

func (r *testStreamRequest) wait(ctx context.Context, s *Session) (*Stream, error) {
	select {
	case <-r.done:
		return r.stream, r.err
	case <-ctx.Done():
		s.mu.Lock()
		defer s.mu.Unlock()
		// A completed request wins over simultaneous cancellation.
		if r.stream != nil || r.err != nil {
			return r.stream, r.err
		}
		s.cancelRequest(&r.StreamRequest)
		return nil, ctx.Err()
	}
}

func (s *Session) OpenStreamQueued(ctx context.Context, onQueued func()) (*Stream, error) {
	request := newTestStreamRequest()
	var raw *Stream
	rv := ctx.Err()
	if rv == nil {
		raw, rv = s.TryCreateStream(&request.StreamRequest)
	}
	if rv != nil && onQueued != nil {
		onQueued()
	}
	if rv == base.ERR_IO_PENDING {
		return request.wait(ctx, s)
	}
	return raw, rv
}

func TestSessionInitialization(t *testing.T) {
	var s Session
	r, err := newQuicheRandom(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.quicConnection.initialize(r, "12345678", time.Now()); err != nil {
		t.Fatal(err)
	}
	u := &s.sent.unacked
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
		s.sent.sendTestPacket(n, initial, s.start, 1200, nil, false)
	}
	if u.packets.Capacity() != 64 || u.packets.Size() != 64 || u.largestSent != 64 {
		t.Fatal("initial packet capacity", u.packets.Capacity(), u.packets.Size(), u.largestSent)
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
