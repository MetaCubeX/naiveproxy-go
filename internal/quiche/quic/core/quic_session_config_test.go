package core

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"
)

func TestNegotiationResumesWritesOutsidePacket(t *testing.T) {
	for _, processing := range []bool{false, true} {
		t.Run(fmt.Sprintf("processing=%t", processing), func(t *testing.T) {
			s := activeTestSession(t)
			s.config().maxUnidirectionalStreams.setReceivedValue(3)
			s.config().maxBidirectionalStreams.setReceivedValue(1)
			st := s.createStream(0)
			st.WriteOrBufferData([]byte("pending"), false)
			if err := st.session.err; err != nil {
				t.Fatal(err)
			}
			writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
			s.writer = writer
			s.framer.isProcessingPacket = processing
			s.onConfigNegotiated()
			if s.err != nil || (len(writer.pending) != 0) == processing || st.HasBufferedData() != processing {
				t.Fatalf("waiting=%t datagrams=%d s.err=%v", st.HasBufferedData(), len(writer.pending), s.err)
			}
			if !processing {
				_, frames := readApplicationFrames(t, s, <-writer.pending)
				if len(frames) != 1 || frames[0].typ != frameStream || frames[0].streamFrame.streamID != st.id || string(frames[0].streamFrame.dataBuffer) != "pending" {
					t.Fatal(frames)
				}
			}
		})
	}
}

func TestHTTP3InitialUnidirectionalLimits(t *testing.T) {
	for _, rejected := range []bool{false, true} {
		for _, limit := range []int{-1, 0, 1, 2, 3, 4} {
			t.Run(fmt.Sprintf("limit=%d/rejected=%t", limit, rejected), func(t *testing.T) {
				s := activeTestSession(t)
				s.config().initialMaxStreamDataBytesUnidirectional.setReceivedValue(0)
				s.flowController.sendWindowOffset = 0
				initializeTestStreams(s)
				if s.ietfStreamIDManager.unidirectional.outgoingStreamCount != 3 || s.ietfStreamIDManager.unidirectional.outgoingMaxStreams != 3 || s.ietfStreamIDManager.unidirectional.nextOutgoingStreamID != 14 {
					t.Fatalf("initial stream manager %+v", s.ietfStreamIDManager.unidirectional)
				}
				if rejected {
					s.attemptedZeroRTT = true
					early, err := ParseTransportParameters(IsServer, []byte{byte(kInitialMaxStreamsUni), 1, 3})
					if err != nil {
						t.Fatal(err)
					}
					if code, details := s.processTransportParameters(early, true); code != qNoError {
						t.Fatal(code, details)
					}
					s.onConfigNegotiated()
					if s.err != nil {
						t.Fatal(s.err)
					}
				}
				// An absent initial_max_streams_uni has the default value zero.
				params := []byte{byte(kInitialMaxStreamDataUni), 1, 42}
				if limit >= 0 {
					params = append(params, byte(kInitialMaxStreamsUni), 1, byte(limit))
				}
				peer, err := ParseTransportParameters(IsServer, params)
				if err != nil {
					t.Fatal(err)
				}
				peer.initialSourceConnectionID = &s.packetCreator.serverConnectionID
				originalID := s.getOriginalDestinationConnectionID()
				peer.originalDestinationConnectionID = &originalID
				if code, details := s.processTransportParameters(peer, false); code != qNoError {
					t.Fatal(code, details)
				}
				if peer.initialMaxStreamsUni.hasBeenRead != (limit >= 0) || !s.config().maxUnidirectionalStreams.hasReceiveValue {
					t.Fatal("bad transport parameter presence")
				}
				s.wasZeroRTTRejected = rejected
				s.onConfigNegotiated()
				err = s.err
				if limit < 3 {
					expected := qZeroRTTResumptionLimitReduced
					if rejected {
						expected = qZeroRTTUnretransmittable
					}
					var ce *ConnectionError
					if !errors.As(err, &ce) || ce.internal != expected {
						t.Fatalf("limit %d: %v", limit, err)
					}
					return
				}
				if err != nil || s.ietfStreamIDManager.unidirectional.outgoingMaxStreams != uint32(limit) {
					t.Fatal(err, s.ietfStreamIDManager.unidirectional)
				}

				for index, st := range testStaticStreams(s) {
					if st.ID() != uint32(2+index*4) || !st.isStatic || testSendStreamType(st) != [3]uint64{0, 3, 2}[index] {
						t.Fatalf("static stream %d: %+v", index, st)
					}
					if st.flowController.sendWindowOffset != 42 || st.HasBufferedData() {
						t.Fatalf("static send state: %+v", st)
					}
				}
				if s.shouldKeepConnectionAlive() {
					t.Fatal("static streams keeping idle connection alive")
				}
			})
		}
	}
}

type earlyDataVisitor struct {
	ClientApplication
	s         *Session
	levels    []encryptionLevel
	attempted bool
}

func (*earlyDataVisitor) cancelStreamCallbacks() {}

func (v *earlyDataVisitor) SendInitialData() {
	v.levels = append(v.levels, v.s.encryptionLevel)
	v.attempted = v.s.attemptedZeroRTT
}

func TestReadKeyRequiresACKEncrypter(t *testing.T) {
	s := activeTestSession(t)
	h := &s.cryptoStream.TLSClientHandshaker
	if testQUICMethod.SetReadSecret(h.SSL, boringEncryptionLevel(handshake), testAES128, make([]byte, 32)) ||
		s.framer.decrypter[handshake] != nil || s.err != nil {
		t.Fatal("read key installed without an ACK key or closed the session", s.err)
	}
}

func TestSettingsWriteFailureClosesQUIC(t *testing.T) {
	s := activeTestSession(t)
	spdy := s.testClient().SpdySession
	s.application = spdy
	s.RequireConfirmation = false
	s.callback = func(err error) { t.Fatal("completed CryptoConnect before socket cleanup", err) }
	s.writer = newChromiumPacketWriter(nil)
	spdy.SendControlStream = newSendControlStream(&capturedStream{}, SettingsFrame{}, NewQuicheRandom(bytes.NewReader(nil)))
	h := &s.cryptoStream.TLSClientHandshaker
	if !testQUICMethod.SetWriteSecret(h.SSL, boringEncryptionLevel(earlyData), testAES128, make([]byte, 32)) {
		t.Fatal("SetWriteSecret reported an HTTP/3 error to TLS")
	}
	if !errors.Is(s.err, io.EOF) || s.writer.finalWrite || spdy.SendControlStream.settingsSent {
		t.Fatal("missing control stream entropy failure", s.err)
	}
	if s.callback == nil {
		t.Fatal("lost the pending handshake failure")
	}
	if !h.isConnectionClosed || testQUICMethod.SetReadSecret(h.SSL, boringEncryptionLevel(handshake), testAES128, make([]byte, 32)) || !errors.Is(s.err, io.EOF) {
		t.Fatal("SetReadSecret accepted a key or changed the original error", s.err)
	}
}

func TestEarlyDataSessionNotifications(t *testing.T) {
	s := activeTestSession(t)
	v := &earlyDataVisitor{s: s}
	s.application = v
	h := &s.cryptoStream.TLSClientHandshaker
	key := make([]byte, 32)
	if !testQUICMethod.SetWriteSecret(h.SSL, boringEncryptionLevel(earlyData), testAES128, key) {
		t.Fatal("SetWriteSecret failed")
	}
	if !v.attempted || len(v.levels) != 1 || v.levels[0] != earlyData {
		t.Fatal("initial data sent before the early key was installed", v.levels)
	}
	if !testQUICMethod.SetWriteSecret(h.SSL, boringEncryptionLevel(handshake), testAES128, key) {
		t.Fatal("SetWriteSecret failed")
	}
	if len(v.levels) != 2 || v.levels[1] != earlyData || s.framer.encrypter[handshake] == nil {
		t.Fatal("handshake key changed the application data level", v.levels)
	}
	h.encryptionEstablished = false
	s.onZeroRTTRejected()
	if !s.wasZeroRTTRejected || s.GetCryptoStream().EarlyDataAccepted() || s.err != nil {
		t.Fatal("expected immediate rejection independent of ALPS", s.err)
	}
}

func TestIdleStreamWindowUpdateSchedulesOnCanWrite(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.flowController.sendWindowOffset = 0
	if st.HasBufferedData() || st.finBuffered {
		t.Fatal("stream should start idle")
	}
	st.onWindowUpdateFrame(windowUpdateFrame{streamID: st.id, maxData: 1})
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	if !s.writeBlockedStreams.hasWriteBlockedDataStreams() || !s.willingAndAbleToWrite() {
		t.Fatal("newly unblocked stream did not enter the write scheduler")
	}
	s.writer.forceWriteBlocked = false
	f := s.scopedPacketFlusher()
	defer f.clear()
	s.onCanWrite()
	if s.writeBlockedStreams.hasWriteBlockedDataStreams() || s.willingAndAbleToWrite() || s.err != nil || len(f.conn.packetCreator.queuedFrames) != 0 {
		t.Fatal("empty write should drain without writing a packet", s.err)
	}
	st.onWindowUpdateFrame(windowUpdateFrame{streamID: st.id, maxData: 2})
	if err := st.session.err; err != nil || s.writeBlockedStreams.hasWriteBlockedDataStreams() {
		t.Fatal("extending an already open window should not reschedule", err)
	}
}

func TestChromiumNegotiatedConfigSnapshot(t *testing.T) {
	s := activeTestSession(t)
	s.config().connectionMigrationDisabled.setReceivedValue(1)
	s.config().connectionOptions.receiveValues = []uint32{41, 42}
	s.config().maxUnidirectionalStreams.setReceivedValue(3)
	s.onChromiumConfigNegotiated()
	if s.err != nil {
		t.Fatal(s.err)
	}
	s.config().connectionOptions.receiveValues[0] = 0
	if !s.connectionMigrationDisabled || len(s.receivedConnectionOptions) != 2 || s.receivedConnectionOptions[0] != 41 {
		t.Fatal("missing negotiated options snapshot")
	}
}

func TestHTTP3StopSendingBeforeSettings(t *testing.T) {
	for _, id := range []uint32{2, 6, 10} {
		s := activeTestSession(t)
		initializeTestStreams(s)
		err := s.processFrame(application, stopSendingFrame{streamID: id}.quicFrame(), time.Now())
		var ce *ConnectionError
		if !errors.As(err, &ce) || ce.internal != qHTTPClosedCriticalStream || !ce.Application || ce.Code != 0x104 {
			t.Fatalf("STOP_SENDING on stream %d: %v", id, err)
		}
	}
}

func TestSavedConfigAfterHandshakeConfirmation(t *testing.T) {
	s := activeTestSession(t)
	s.cryptoStream.state = handshakeComplete
	cfg := s.config()
	cfg.initialMaxStreamDataBytesUnidirectional = fixedUint62{}
	cfg.initialMaxStreamDataBytesOutgoingBidirectional.setReceivedValue(0)
	cfg.initialMaxStreamDataBytesOutgoingBidirectional.setSendValue(23)
	cfg.initialMaxStreamDataBytesIncomingBidirectional.setReceivedValue(37)
	cfg.initialMaxStreamDataBytesIncomingBidirectional.setSendValue(41)
	check := func() {
		t.Helper()
		for id, want := range [][2]uint64{{0, 23}, {37, 41}, {0, 6 << 20}, {0, 6 << 20}} {
			send := getReceivedFlowControlWindow(s, uint32(id))
			receive := getInitialStreamFlowControlWindowToSend(s, uint32(id))
			if send != want[0] || receive != want[1] {
				t.Fatalf("stream %d: windows %d/%d, want %v", id, send, receive, want)
			}
		}
		if s.savedConfig.hasReceivedInitialMaxStreamDataBytesUnidirectional() || !s.savedConfig.hasReceivedInitialMaxStreamDataBytesOutgoingBidirectional() {
			t.Fatal("missing and explicitly zero windows became indistinguishable")
		}
	}
	check()
	s.cryptoStream.onHandshakeDoneReceived()
	if s.err != nil {
		t.Fatal(s.err)
	}
	if s.config() != nil {
		t.Fatal("confirmed session retained the handshake config")
	}
	*cfg = QuicConfig{}
	check()
	s.cryptoStream.onHandshakeDoneReceived()
	if s.err != nil {
		t.Fatal(s.err)
	}
	check()
}
