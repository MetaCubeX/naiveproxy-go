package core

import (
	"errors"
	"fmt"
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
			if err := st.WriteOrBufferData([]byte("pending"), false); err != nil {
				t.Fatal(err)
			}
			writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
			s.writer = writer
			s.framer.isProcessingPacket = processing
			s.mu.Lock()
			err := s.onConfigNegotiated()
			s.mu.Unlock()
			if err != nil || (len(writer.pending) != 0) == processing || st.hasBufferedData() != processing {
				t.Fatalf("waiting=%t datagrams=%d err=%v", st.hasBufferedData(), len(writer.pending), err)
			}
			if !processing {
				_, frames := readApplicationFrames(t, s, <-writer.pending)
				if len(frames) != 1 || frames[0].typ != fStream || frames[0].id != st.id || string(frames[0].data) != "pending" {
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
					early, err := ParseTransportParameters([]byte{tpInitialMaxStreamsUni, 1, 3}, true)
					if err != nil {
						t.Fatal(err)
					}
					if err := s.processTransportParameters(early, true); err != nil {
						t.Fatal(err)
					}
					if err := s.onConfigNegotiated(); err != nil {
						t.Fatal(err)
					}
				}
				// An absent initial_max_streams_uni has the default value zero.
				params := []byte{tpInitialMaxStreamDataUni, 1, 42}
				if limit >= 0 {
					params = append(params, tpInitialMaxStreamsUni, 1, byte(limit))
				}
				peer, err := ParseTransportParameters(params, true)
				if err != nil {
					t.Fatal(err)
				}
				peer.initialSourceConnectionID = &s.creator.serverID
				originalID := s.getOriginalDestinationConnectionID()
				peer.originalDestinationConnectionID = &originalID
				if err := s.processTransportParameters(peer, false); err != nil {
					t.Fatal(err)
				}
				if peer.initialMaxStreamsUni.hasBeenRead != (limit >= 0) || !s.config().maxUnidirectionalStreams.hasReceiveValue {
					t.Fatal("bad transport parameter presence")
				}
				s.wasZeroRTTRejected = rejected
				err = s.onConfigNegotiated()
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
					if st.ID() != uint64(2+index*4) || !st.isStatic || st.staticType != [3]uint64{0, 3, 2}[index] {
						t.Fatalf("static stream %d: %+v", index, st)
					}
					if st.flowController.sendWindowOffset != 42 || st.hasBufferedData() {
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
	s                   *Session
	levels              []encryptionLevel
	attempted, rejected bool
}

func (v *earlyDataVisitor) SendInitialData() error {
	if !v.s.mu.TryLock() {
		return errors.New("transport lock held while sending initial data")
	}
	defer v.s.mu.Unlock()
	v.levels = append(v.levels, v.s.encryptionLevel)
	v.attempted = v.s.attemptedZeroRTT
	return nil
}

func (v *earlyDataVisitor) OnZeroRTTRejected() {
	if v.s.mu.TryLock() {
		v.rejected = v.s.wasZeroRTTRejected
		v.s.mu.Unlock()
	}
}

func TestEarlyDataSessionNotifications(t *testing.T) {
	s := activeTestSession(t)
	v := &earlyDataVisitor{s: s}
	s.application = v
	s.mu.Lock()
	defer s.mu.Unlock()
	h := &s.cryptoStream.TLSClientHandshaker
	key := make([]byte, 32)
	if err := h.SetWriteSecret(boringLevel(earlyData), tlsAES128GCMSHA256, key); err != nil {
		t.Fatal(err)
	}
	if !v.attempted || len(v.levels) != 1 || v.levels[0] != earlyData {
		t.Fatal("initial data sent before the early key was installed", v.levels)
	}
	if err := h.SetWriteSecret(boringLevel(handshake), tlsAES128GCMSHA256, key); err != nil {
		t.Fatal(err)
	}
	if len(v.levels) != 2 || v.levels[1] != earlyData || s.framer.encrypter[handshake] == nil {
		t.Fatal("handshake key changed the application data level", v.levels)
	}
	h.encryptionEstablished = false
	s.onZeroRTTRejected()
	if !v.rejected || s.err != nil {
		t.Fatal("expected immediate rejection independent of ALPS", s.err)
	}
}

func TestIdleStreamWindowUpdateSchedulesOnCanWrite(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.flowController.sendWindowOffset = 0
	if st.hasBufferedData() || st.finBuffered {
		t.Fatal("stream should start idle")
	}
	if err := st.onWindowUpdateFrame(quicFrame{typ: fMaxStreamData, id: st.id, offset: 1}); err != nil {
		t.Fatal(err)
	}
	if !s.writeBlockedStreams.hasWriteBlockedDataStreams() || !s.willingAndAbleToWrite() {
		t.Fatal("newly unblocked stream did not enter the write scheduler")
	}
	f := s.scopedPacketFlusher(nil, s.start)
	defer f.clear()
	s.onCanWrite(&f)
	if s.writeBlockedStreams.hasWriteBlockedDataStreams() || s.willingAndAbleToWrite() || s.err != nil || len(f.current.frames) != 0 {
		t.Fatal("empty write should drain without writing a packet", s.err)
	}
	if err := st.onWindowUpdateFrame(quicFrame{typ: fMaxStreamData, id: st.id, offset: 2}); err != nil || s.writeBlockedStreams.hasWriteBlockedDataStreams() {
		t.Fatal("extending an already open window should not reschedule", err)
	}
}

func TestChromiumNegotiatedConfigSnapshot(t *testing.T) {
	s := activeTestSession(t)
	s.config().connectionMigrationDisabled.setReceivedValue(1)
	s.config().receivedConnectionOptions = []uint32{41, 42}
	s.config().maxUnidirectionalStreams.setReceivedValue(3)
	if err := s.onChromiumConfigNegotiated(); err != nil {
		t.Fatal(err)
	}
	s.config().receivedConnectionOptions[0] = 0
	if !s.connectionMigrationDisabled || len(s.receivedConnectionOptions) != 2 || s.receivedConnectionOptions[0] != 41 {
		t.Fatal("missing negotiated options snapshot")
	}
}

func TestHTTP3StopSendingBeforeSettings(t *testing.T) {
	for _, id := range []uint32{2, 6, 10} {
		s := activeTestSession(t)
		initializeTestStreams(s)
		err := s.processFrame(application, quicFrame{typ: fStopSending, id: id}, time.Now())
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
		for id, want := range [][2]uint64{{0, 23}, {37, 41}, {0, quicStreamMaxRecvWindowSize}, {0, quicStreamMaxRecvWindowSize}} {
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
	if err := s.cryptoStream.onHandshakeDoneReceived(s.start); err != nil {
		t.Fatal(err)
	}
	if s.config() != nil {
		t.Fatal("confirmed session retained the handshake config")
	}
	*cfg = quicConfig{}
	check()
	if err := s.cryptoStream.onHandshakeDoneReceived(s.start); err != nil {
		t.Fatal(err)
	}
	check()
}
