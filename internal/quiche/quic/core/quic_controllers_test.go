package core

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

func TestWriteBlockedList(t *testing.T) {
	rng := rand.New(rand.NewSource(766))
	var rc referenceCases
	var w writeBlockedList
	var streams []uint32
	for i := 0; i < 5000; i++ {
		var id uint32
		action := 0
		urgency, inc, n := int32(rng.Intn(8)), rng.Intn(2), rng.Intn(21000)
		if i < 35 {
			id = uint32(4 * (i - 3))
			if i < 3 {
				id = uint32(2 + 4*i)
			}
			w.registerStream(id, !isBidirectionalStreamID(id), HttpStreamPriority{urgency, inc != 0})
			streams = append(streams, id)
		} else {
			id = streams[rng.Intn(len(streams))]
			choice := rng.Intn(20)
			if choice < 6 || w.numBlockedStreams() == 0 {
				action = 1
				w.addStream(id)
			} else if choice < 10 && isBidirectionalStreamID(id) {
				action = 2
				w.updateStreamPriority(id, HttpStreamPriority{urgency, inc != 0})
			} else {
				action = 3
				id = w.popFront()
				w.updateBytesForStream(id, uint(n))
				if inc != 0 {
					w.addStream(id)
				}
			}
		}
		rc.check(fmt.Sprintf("W %d %d %d %d %d", action, id, urgency, inc, n), id, w.numBlockedStreams(), w.numBlockedSpecialStreams(), bit(w.isStreamBlocked(id)))
	}
	rc.run(t, "60c06206b10ae27ceac0ba4200d758d0408b3a3cf3cb194f393e901217a4684d")
}

func TestFlowController(t *testing.T) {
	var rc referenceCases
	rng := rand.New(rand.NewSource(178))
	s := new(Session)
	s.controlFrameManager = newControlFrameManager(s)
	s.sentPacketManager = &sentPacketManager{}
	ctrl := &s.controlFrameManager
	s.sentPacketManager.rttStats.smoothedRTT = 40 * time.Millisecond
	rc.check("T 40000 0", 1, 40000, 40000, 40000, 0, 20000)
	session := newFlowController(s, getInvalidStreamID(), true, 32768, 15<<20, sessionReceiveWindowLimit, true, nil)
	f := newFlowController(s, 12, false, 8192, 6<<20, streamReceiveWindowLimit, session.autoTuneReceiveWindow, &session)

	updates, blocks := 0, 0
	var now int64 = 1
	for i := 0; i < 3999; i++ {
		now += int64(rng.Intn(5000))
		n := uint64(rng.Intn(1 << 20))
		action := rng.Intn(6)
		if action == 4 && i < 600 {
			action = 0
		}
		ok := false
		switch action {
		case 0:
			n = min(n*3, min(f.receiveWindowOffset-f.bytesConsumed, session.receiveWindowOffset-session.bytesConsumed))
			s.setTestTime(time.UnixMicro(now))
			f.addBytesConsumed(n)
			session.addBytesConsumed(n)
		case 1:
			n = f.receiveWindowOffset - n + 150000
			ok = f.updateHighestReceivedOffset(n)
		case 2:
			n = min(f.sendWindowSize(), n*2)
			f.addBytesSent(n)
			if s.err != nil {
				t.Fatal(s.err)
			}
			f.maybeSendBlocked()
		case 3:
			n = f.bytesSent + n
			ok = f.updateSendWindowOffset(n)
		case 4:
			n *= 80
			f.ensureWindowAtLeast(n)
		case 5:
			f.maybeSendBlocked()
		}
		for _, fr := range ctrl.testFrames() {
			if fr.typ == frameWindowUpdate {
				updates++
			} else {
				blocks++
			}
		}
		for !ctrl.controlFrames.Empty() {
			ctrl.controlFrames.PopFront()
		}
		rc.check(fmt.Sprintf("L %d %d %d", now, action, n), bit(ok), f.sendWindowSize(), f.bytesConsumed, f.receiveWindowOffset,
			f.receiveWindowSize, f.highestReceivedByteOffset, bit(f.flowControlViolation()), session.receiveWindowOffset, session.receiveWindowSize, updates, blocks)
	}
	rc.run(t, "d32564643290f8eb0fe0b89404ccce2188dbb2bcfb14292372659b22b8a29389")
}

func (m *controlFrameManager) testFrames() []quicFrame {
	frames := make([]quicFrame, m.controlFrames.Size())
	for i := range frames {
		frames[i] = *m.controlFrames.At(i)
	}
	return frames
}

func (m *controlFrameManager) nextFrame() (quicFrame, bool) {
	if m.hasPendingRetransmission() {
		return m.nextPendingRetransmission(), true
	}
	if m.hasBufferedFrames() {
		return *m.controlFrames.At(int(m.leastUnsent - m.leastUnacked)), true
	}
	return quicFrame{}, false
}

func TestControlFrameManager(t *testing.T) {
	var rc referenceCases
	rng := rand.New(rand.NewSource(4127))
	m := newControlFrameManager(&Session{})
	sent := make(map[uint32]quicFrame)
	for i := 0; i < 5000; i++ {
		action := rng.Intn(4)
		id := uint32(4 * rng.Intn(8))
		chance := rng.Intn(12)
		if m.leastUnsent > 1 && chance < 5 {
			action = 5
			id = m.leastUnacked
			if id >= m.leastUnsent || rng.Intn(3) == 0 {
				id = 1 + uint32(rng.Intn(int(m.leastUnsent-1)))
			} else if rng.Intn(3) == 0 {
				action = 6
				id += uint32(rng.Intn(int(m.leastUnsent - id)))
			}
		} else if m.willingToWrite() && chance < 10 {
			action = 4
		}
		input := fmt.Sprintf("U %d %d", action, id)
		acked := false
		switch action {
		case 0:
			m.writeOrBufferWindowUpdate(id, 500)
		case 1:
			m.writeOrBufferStreamsBlocked(1, true)
		case 2:
			m.writeOrBufferMaxStreams(3, false)
		case 3:
			m.writeOrBufferBlocked(id, 100)
		case 4:
			f, ok := m.nextFrame()
			if !ok {
				t.Fatal("missing frame")
			}
			id = getControlFrameID(&f)
			sent[id] = f
			m.onControlFrameSent(f)
		case 5:
			acked = m.onControlFrameAcked(sent[id])
		case 6:
			m.onControlFrameLost(sent[id])
		}
		if m.delegate.err != nil {
			t.Fatal(m.delegate.err)
		}
		rc.check(input, id, bit(acked), m.leastUnacked, m.leastUnsent, m.controlFrames.Size(), m.pendingRetransmissions.Size(), m.numBufferedMaxStreamFrames, len(m.windowUpdateFrames), bit(m.willingToWrite()))
	}
	rc.run(t, "bcf60e46b729c9f720fdb2f240f27a280cab83a0e5b421e92f00c6296656e1d0")
}

func TestControlFrameManagerBufferLimit(t *testing.T) {
	s := activeTestSession(t)
	m := &s.controlFrameManager
	for i := 0; i < maxNumControlFrames; i++ {
		m.writeOrBufferBlocked(0, uint64(i))
	}
	if s.err != nil || m.controlFrames.Size() != 1000 || m.leastUnsent != 1 {
		t.Fatal("failed to buffer exactly 1000 frames", s.err, m.controlFrames.Size(), m.leastUnsent)
	}
	m.writeOrBufferBlocked(0, 1000)
	ce, ok := s.err.(*ConnectionError)
	if !ok || ce.internal != qTooManyBufferedControlFrames || ce.Reason != "More than 1000buffered control frames, least_unacked: 1, least_unsent_: 1" {
		t.Fatal(s.err)
	}
	s.releaseTransportState()
	m.writeOrBufferBlocked(0, 1001)
	if !m.controlFrames.Empty() {
		t.Fatal("late frame retained after session teardown")
	}
}

func TestControlFrameManagerSendAndRetransmit(t *testing.T) {
	s := activeTestSession(t)
	m := &s.controlFrameManager
	m.writeOrBufferWindowUpdate(4, 500)
	m.writeOrBufferMaxStreams(5, false)
	m.writeOrBufferBlocked(0, 100)
	s.writer.forceWriteBlocked = false
	f := s.scopedPacketFlusher()
	p := &s.packetCreator
	if p.packet.encryptionLevel != application {
		t.Fatal("packet")
	}
	s.cryptoStream.encryptionEstablished = false
	m.onCanWrite()
	if m.leastUnsent != 1 || len(p.packet.retransmittableFrames) != 0 {
		t.Fatal("sent before encryption")
	}
	s.cryptoStream.encryptionEstablished = true
	m.onCanWrite()
	if m.leastUnsent != 4 || m.numBufferedMaxStreams() != 1 || len(p.packet.retransmittableFrames) != 3 {
		t.Fatal("initial send", s.err, p.packet.retransmittableFrames)
	}
	previous := p.packet.retransmittableFrames[0]
	maxStreams := p.packet.retransmittableFrames[1]
	third := p.packet.retransmittableFrames[2]
	f.clear()
	m.onControlFrameLost(third)
	m.onControlFrameLost(previous)
	m.onControlFrameLost(third)
	m.onControlFrameLost(maxStreams)
	if next := m.nextPendingRetransmission(); m.pendingRetransmissions.Size() != 3 || getControlFrameID(&next) != 3 {
		t.Fatal("lost frame ordering")
	}

	// A newer update for the same stream retires the older frame, even
	// when it was already in the pending retransmission list.
	f = s.scopedPacketFlusher()
	if s.packetCreator.packet.encryptionLevel != application {
		t.Fatal("missing control packet")
	}
	m.writeOrBufferWindowUpdate(4, 1000)
	if len(f.conn.packetCreator.packet.retransmittableFrames) != 1 || getControlFrameID(&f.conn.packetCreator.packet.retransmittableFrames[0]) != 4 {
		t.Fatal("update queued despite active packet")
	}
	f.clear()
	if m.pendingRetransmissions.Size() != 2 || m.leastUnacked != 2 || m.onControlFrameAcked(previous) || m.windowUpdateFrames[4] != 4 {
		t.Fatal("window update replacement", s.err)
	}
	s.writer.forceWriteBlocked = true
	m.writeOrBufferBlocked(4, 500)
	s.writer.forceWriteBlocked = false
	f = s.scopedPacketFlusher()
	defer f.clear()
	p = &s.packetCreator
	if p.packet.encryptionLevel != application {
		t.Fatal("missing retransmission packet")
	}
	m.onCanWrite()
	if m.hasPendingRetransmission() || !m.hasBufferedFrames() || m.leastUnsent != 5 ||
		len(p.packet.retransmittableFrames) != 2 || getControlFrameID(&p.packet.retransmittableFrames[0]) != 3 || getControlFrameID(&p.packet.retransmittableFrames[1]) != 2 {
		t.Fatal("retransmissions must be sent in loss order before new frames", s.err, p.packet.retransmittableFrames)
	}
	if !m.onControlFrameAcked(maxStreams) || m.onControlFrameAcked(maxStreams) || m.numBufferedMaxStreams() != 0 {
		t.Fatal("MAX_STREAMS tracking")
	}
	m.onCanWrite()
	if m.willingToWrite() || m.leastUnsent != 6 || s.err != nil {
		t.Fatal("pending unsent frame", s.err, p.packet.retransmittableFrames)
	}
}
