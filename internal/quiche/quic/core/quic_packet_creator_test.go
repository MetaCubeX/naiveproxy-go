package core

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

type creatorWrite struct {
	id     uint32
	off    uint64
	n      int
	fin    bool
	window uint64
	action int // encryption level in a mixed flight
}

func creatorKeys(t *testing.T) *quicCrypter {
	t.Helper()
	enc := newAES128GCMCrypter()
	if enc.setKey(bytes.Repeat([]byte{1}, 16)) != nil || !enc.setIV(bytes.Repeat([]byte{2}, 12)) || enc.setHeaderProtectionKey(bytes.Repeat([]byte{3}, 16)) != nil {
		t.Fatal("test encrypter")
	}
	return enc
}

// Match PacketWriter in testdata/packet_creator_reference.inc. A real
// QuicConnection also updates the packet number length as its congestion
// window and the space left in the datagram change.
type creatorWriter struct {
	creator  *packetCreator
	datagram coalescedPacket
	coalesce bool
	collect  bool
	budget   int
	window   uint64
	out      strings.Builder
	err      error
}

func (w *creatorWriter) onUnrecoverableError(code QuicErrorCode, details string) {
	w.err = newConnectionCloseFrame(code, 0, details, 0)
}

func (w *creatorWriter) getPacketBuffer() []byte {
	return make([]byte, w.creator.maxPacketLength)
}

func (w *creatorWriter) shouldGeneratePacket(bool, bool) bool {
	return w.err == nil && w.budget != 0
}
func (w *creatorWriter) maybeBundleOpportunistically(transmissionType) {}
func (w *creatorWriter) getFlowControlSendWindowSize(uint32) uint64    { return w.window }

func (w *creatorWriter) getSerializedPacketFate(encryptionLevel) serializedPacketFate {
	if w.coalesce {
		return coalescePacket
	}
	return sendToWriter
}

func (w *creatorWriter) printWire(b []byte) {
	fmt.Fprintf(&w.out, "%d.%x ", len(b), sha256.Sum256(b))
}

func (w *creatorWriter) flushCoalesced() error {
	if w.datagram.length == 0 {
		return nil
	}
	dst := make([]byte, maxOutgoingPacketSize)
	n := w.creator.serializeCoalescedPacket(&w.datagram, dst)
	if n == 0 {
		return fmt.Errorf("could not serialize coalesced packet")
	}
	w.printWire(dst[:n])
	w.datagram.clear()
	return nil
}

func (w *creatorWriter) onSerializedPacket(packet serializedPacket) {
	w.budget--
	if !w.collect {
		w.printWire(packet.encryptedBuffer)
		return
	}
	add := func() bool { return w.datagram.maybeCoalescePacket(&packet, uint16(w.creator.maxPacketLength)) }
	if !add() {
		if err := w.flushCoalesced(); err != nil {
			w.err = err
			return
		}
		if !add() {
			w.err = fmt.Errorf("could not coalesce packet %d", packet.packetNumber)
			return
		}
	}
	if w.datagram.length < w.datagram.limit {
		w.creator.setSoftMaxPacketLength(int(w.datagram.limit - w.datagram.length))
	}
}

func (rc *referenceCases) creator(t *testing.T, enc *quicCrypter, mode, maximum, pn, soft, prefix, budget int, writes ...creatorWrite) {
	t.Helper()
	var in strings.Builder
	fmt.Fprintf(&in, "G %d %d %d %d %d %d %d", mode, maximum, pn, soft, prefix, budget, len(writes))
	rnd := &QuicheRandom{state: [4]uint64{1, 2, 3, 4}}
	writer := &creatorWriter{budget: budget, coalesce: mode != 0, collect: mode == 4}
	framer := newQuicFramer()
	producer := &Session{}
	producer.streamMap = make(map[uint32]*Stream)
	framer.dataProducer = producer
	creator := newPacketCreator("abcdefgh", framer, rnd, writer)
	writer.creator = &creator
	levels := [...]encryptionLevel{application, earlyData, initial, handshake}
	level := initial
	if mode == 4 {
		for _, l := range levels {
			creator.setEncrypter(l, enc)
		}
	} else {
		level = levels[mode]
		creator.setEncrypter(level, enc)
	}
	creator.packet.encryptionLevel = level
	creator.packet.packetNumberLength = uint8(pn)
	creator.setMaxPacketLength(uint64(maximum))
	creator.flusherAttached = true
	if soft > 0 {
		creator.setSoftMaxPacketLength(soft)
	}
	if prefix != 0 {
		var ok bool
		switch prefix {
		case -1:
			ok = creator.addFrame(pingFrame{}.quicFrame(), notRetransmission)
		case -2:
			ok = creator.addPathResponseFrame(pathFrameBuffer{})
		default:
			ok = creator.addFrame(paddingFrame{numPaddingBytes: int32(prefix)}.quicFrame(), notRetransmission)
		}
		if !ok {
			t.Fatalf("test prefix %s", in.String())
		}
	}
	var total uint64
	fins := 0
	for _, w := range writes {
		action := mode
		if mode == 4 {
			action = w.action
			fmt.Fprintf(&in, " %d", action)
			if level != levels[action] {
				creator.flushCurrentPacket()
				if err := writer.err; err != nil {
					t.Fatalf("%s: %v", in.String(), err)
				}
				level = levels[action]
				creator.packet.encryptionLevel = level
			}
		}
		fmt.Fprintf(&in, " %d %d %d %d %d", w.id, w.off, w.n, bit(w.fin), w.window)
		writer.window = w.window
		// Use the same byte pattern as the reference PacketWriter. The
		// framer reads the bytes through the real session send buffers.
		var sendBuffer *streamSendBufferInlining
		if action >= 2 {
			sendBuffer = &producer.cryptoStream.substreams[getPacketNumberSpace(level)].sendBuffer
		} else {
			if producer.streamMap[w.id] == nil {
				producer.streamMap[w.id] = &Stream{id: w.id}
			}
			sendBuffer = &producer.streamMap[w.id].sendBuffer
		}
		if w.n != 0 {
			data := make([]byte, w.n)
			for i := range data {
				data[i] = byte(uint64(w.id)*53 + w.off + uint64(i))
			}
			sendBuffer.streamOffset = w.off
			sendBuffer.saveStreamData(data)
		}
		if action >= 2 {
			n, _ := creator.consumeCryptoData(level, uint64(w.n), w.off)
			total += n
		} else {
			n, fin := creator.consumeData(w.id, uint64(w.n), w.off, w.fin)
			total += n
			fins += bit(fin)
		}
	}
	creator.flush()
	if err := writer.err; err != nil {
		t.Fatalf("%s: %v", in.String(), err)
	}
	if err := writer.flushCoalesced(); err != nil {
		t.Fatalf("%s: %v", in.String(), err)
	}
	fmt.Fprintf(&writer.out, "%d %d", total, fins)
	rc.check(in.String(), writer.out.String())
}

func TestPacketCreatorFrameRetries(t *testing.T) {
	// Compare the acceptance and ciphertext of 36 QuicPacketCreator
	// cases. Empty and full packets consult ShouldGeneratePacket.
	// A frame that fits in a pending packet does not.
	var rc referenceCases
	for _, padding := range []int{0, 4, -1} {
		for g, gate := range []string{"blocked", "paced", "open"} {
			for action, typ := range []quicFrameType{framePathResponse, frameAck, frameWindowUpdate, framePing} {
				s := activeTestSession(t)
				s.packetCreator.serverConnectionID = "abcdefgh"
				s.packetCreator.setEncrypter(application, creatorKeys(t))
				s.SetMaxPacketLength(1250)
				// The reference writer accepts every packet while open,
				// including a retry after filling the first datagram.
				s.writer = &chromiumPacketWriter{pending: make(chan []byte, 1)}
				switch gate {
				case "blocked":
					s.writer.packet = []byte("pending")
				case "paced":
					s.alarms.deadlines[sendSlot] = s.stats.start.Add(time.Second)
				}
				f := s.scopedPacketFlusher()
				p := &s.packetCreator
				if padding != 0 && !p.addFrame(paddingFrame{numPaddingBytes: int32(padding)}.quicFrame(), notRetransmission) {
					t.Fatal("padding")
				}
				var ok bool
				switch typ {
				case framePathResponse:
					ok = p.addPathResponseFrame(pathFrameBuffer{})
				case frameAck:
					ack := &ackFrame{largestAcked: 23, packets: packetNumberQueue{{23, 24}}}
					ok = s.packetCreator.flushAckFrame(ack.quicFrame())
				case frameWindowUpdate:
					frame := windowUpdateFrame{controlFrameID: 1, streamID: 4, maxData: 100}
					ok = s.packetCreator.consumeRetransmittableControlFrame(frame.quicFrame())
				case framePing:
					ok = s.packetCreator.consumeRetransmittableControlFrame(pingFrame{}.quicFrame())
				}
				f.flush()
				if s.err != nil {
					t.Fatal(s.err)
				}
				var out strings.Builder
				printWire := func(b []byte) {
					fmt.Fprintf(&out, "%d.%x ", len(b), sha256.Sum256(b))
				}
				if batch := s.writer.batch; batch != nil {
					for i := 0; i < batch.count; i++ {
						printWire(batch.packet(i))
					}
					s.writer.releaseBatch()
				} else if len(s.writer.pending) != 0 {
					printWire(<-s.writer.pending)
				}
				for !s.bufferedPackets.Empty() {
					printWire(s.popBufferedPacket())
				}
				fmt.Fprint(&out, bit(ok))
				rc.check(fmt.Sprintf("K %d %d %d", padding, g, action), out.String())
			}
		}
	}
	rc.run(t, "cabe18fbeac765e41cfe9528813279ffbeac9eb448c6e176038fbe06c8337f8a")
}

func TestPacketCreatorDataGates(t *testing.T) {
	// Give the C++ creator a budget of zero or one serialized packet.
	// The Go creator asks its connection for the equivalent decision at
	// each write. Compare both the reported consumption and wire bytes.
	var rc referenceCases
	for mode, level := range []encryptionLevel{application, earlyData, initial, handshake} {
		for _, n := range []int{7, 2048} {
			gates := []string{"blocked", "paced", "initial-processing", "pto", "open"}
			if level == initial {
				// MultiPacketChaosProtect is independent of transmission
				// type. Retry must produce the same protected payload.
				gates = append(gates, "retry")
			}
			for _, gate := range gates {
				s := initialTestHandshaker(t).session
				s.packetCreator.random = &QuicheRandom{state: [4]uint64{1, 2, 3, 4}}
				s.replaceInitialServerConnectionID("abcdefgh")
				s.packetCreator.setEncrypter(level, creatorKeys(t))
				s.SetMaxPacketLength(1250)
				s.flowController.sendWindowOffset = 1 << 20
				s.config().initialMaxStreamDataBytesOutgoingBidirectional.setReceivedValue(1 << 20)
				data := make([]byte, n)
				for i := range data {
					data[i] = byte(i)
				}
				budget := 0
				switch gate {
				case "blocked":
					s.writer = &chromiumPacketWriter{packet: []byte("pending")}
				case "paced":
					s.alarms.deadlines[sendSlot] = s.stats.start.Add(time.Second)
				case "initial-processing":
					s.framer.isProcessingPacket = true
				case "pto":
					s.writer = &chromiumPacketWriter{packet: []byte("pending")}
					s.sentPacketManager.pendingTimerTransmissionCount = 1
					budget = 1
				case "open", "retry":
					s.writer = singlePacketWriter()
					budget = 1
				}
				p := s.packetCreator.prepareTestPacket(level, 1, 1250)
				s.coalescedPacket.limit = 1250
				p.delegate = &s.quicConnection
				if gate == "retry" {
					s.packetCreator.setTransmissionType(handshakeRetransmission)
				}
				var consumed uint64
				var fin bool
				if level == initial || level == handshake {
					sub := &s.cryptoStream.substreams[getPacketNumberSpace(level)]
					sub.sendBuffer.saveStreamData(data)
					consumed, _ = s.packetCreator.consumeCryptoData(level, uint64(n), 0)
				} else {
					st := s.createStream(0)
					st.sendBuffer.saveStreamData(data)
					consumed, fin = s.packetCreator.consumeData(0, uint64(n), 0, true)
				}
				var out strings.Builder
				wire := s.firstTestPacket()
				if level == initial && s.coalescedPacket.initialPacket != nil {
					wire = s.coalescedPacket.initialPacket.encryptedBuffer
				}
				if wire == nil {
					wire = s.coalescedPacket.encryptedBuffers[level]
				}
				if len(p.queuedFrames) != 0 {
					if level != application {
						p.packet.fate = coalescePacket
					}

					if !p.serializePacket(make([]byte, 1250), true) {
						t.Fatal("serialize", mode, n, gate)
					}
					wire = p.packet.encryptedBuffer
				}
				if len(wire) != 0 {
					fmt.Fprintf(&out, "%d.%x ", len(wire), sha256.Sum256(wire))
				}
				fmt.Fprintf(&out, "%d %d", consumed, bit(fin))
				rc.check(fmt.Sprintf("G %d 1250 1 0 0 %d 1 0 0 %d 1 1048576", mode, budget, n), out.String())
			}
		}
	}
	rc.run(t, "ab3c4caa82ed547cfb1309532eb387a85c4b62ce21634dc9a11382e864fa0536")
}

func TestConsumeDataReference(t *testing.T) {
	var rc referenceCases
	key := creatorKeys(t)
	const window = 1 << 20
	// QuicSpdyStream writes the HTTP/3 frame header before the payload.
	// Adjacent writes from the same stream may coalesce only *after* the
	// packet creator reserved a new STREAM header. Check both sides of
	// the hard-coded fast-path threshold and the short tail packet.
	for _, mode := range []int{0, 1} {
		for _, pn := range []int{1, 2, 4} {
			for _, off := range []uint64{0, 1, 60, 63, 64, (1 << 14) - 4, 1 << 14, 1 << 30} {
				for _, n := range []int{1, 5, 62, 63, 64, 65, 1198, 1200, 1218, 1220, 1249, 1250, 1451, 1452, 1453, 2450, 2653, 2669, 2670, 2671, 3455, 4096, 16384} {
					rc.creator(t, key, mode, 1250, pn, 0, 0, -1,
						creatorWrite{0, off, 4, false, window, 0},
						creatorWrite{0, off + 4, n, true, window, 0},
						creatorWrite{4, 0, 9, true, window, 0})
				}
			}
		}
	}
	// Unprefixed writes enter ConsumeDataFastPath iff n > 1452. In
	// particular, an otherwise valid short tail cannot take the next flow.
	for _, mode := range []int{0, 1} {
		for _, pn := range []int{1, 2, 4} {
			for _, n := range []int{1, 62, 63, 64, 1208, 1211, 1220, 1221, 1222, 1223, 1451, 1452, 1453, 1454, 2450, 8192, 16385, 65536} {
				for _, same := range []bool{false, true} {
					next := creatorWrite{4, 0, 9, true, window, 0}
					if same {
						next = creatorWrite{0, uint64(n), 0, true, window, 0}
					}
					rc.creator(t, key, mode, 1250, pn, 0, 0, -1, creatorWrite{0, 0, n, false, window, 0}, next)
				}
			}
		}
	}
	rng := rand.New(rand.NewSource(3187))
	for j := 0; j < 2500; j++ {
		mode := rng.Intn(2)
		pn := [...]int{1, 2, 4}[rng.Intn(3)]
		maximum := [...]int{1200, 1230, 1250, 1452}[rng.Intn(4)]
		n := [...]int{0, 1, 2, 5, 63, 64, 1451, 1452, 1453, 6001, 1 + rng.Intn(9000)}[rng.Intn(11)]
		id := [...]uint64{0, 4, 60, 64, 1 << 14, 1 << 30}[rng.Intn(6)]
		off := [...]uint64{0, 1, 63, 64, (1 << 14) - 1, 1 << 14, 1 << 30, 1 << 35}[rng.Intn(8)]
		prefix, soft, budget := 0, 0, -1
		switch j % 5 {
		case 0:
			prefix = -1
		case 1:
			if mode == 0 {
				prefix = -2
			}
		case 2:
			prefix = maximum - 50 - rng.Intn(10)
		case 3:
			soft = 24 + rng.Intn(maximum-24)
		case 4:
			budget = 1 + rng.Intn(6)
		}
		w := creatorWrite{uint32(id), off, n, n == 0 || rng.Intn(2) == 0, window, 0}
		if j%7 == 0 {
			w.window = uint64(rng.Intn(n + 1))
		}
		rc.creator(t, key, mode, maximum, pn, soft, prefix, budget, w, creatorWrite{8, 0, 17, true, window, 0})
	}
	// In particular a FIN-only frame must not consume the exact remaining
	// header length. Try all the tiny residues of a coalesced datagram.
	for _, pn := range []int{1, 2, 4} {
		for space := 0; space <= 20; space++ {
			for _, n := range []int{0, 1, 63, 2000} {
				rc.creator(t, key, 0, 1250, pn, 25+pn+space, 0, -1, creatorWrite{0, 0, n, true, window, 0}, creatorWrite{8, 0, 2, false, window, 0})
				rc.creator(t, key, 0, 1250, pn, 0, 1250-25-pn-space, -1, creatorWrite{0, 0, n, true, window, 0}, creatorWrite{8, 0, 2, false, window, 0})
			}
		}
	}
	rc.run(t, "51b506a27a62754fb485bca578bda6bc34bc2ef7b47a6f939a487280ca3c913f")
}

func TestConsumeCryptoDataReference(t *testing.T) {
	var rc referenceCases
	key := creatorKeys(t)
	for _, mode := range []int{2, 3} {
		for _, maximum := range []int{1200, 1230, 1250, 1452} {
			for _, pn := range []int{1, 2, 4} {
				for _, n := range []int{1, 2, 54, 55, 63, 64, 512, 1024, 1148, 1150, 1184, 1199, 1200, 1201, 1205, 1206, 1207, 1208, 1209, 1210, 1211, 1250, 1452, 1732, 2048, 2400, 4095, 4096, 8192, 16384} {
					rc.creator(t, key, mode, maximum, pn, 0, 0, -1, creatorWrite{0, 0, n, false, maxVarInt, 0})
				}
			}
		}
	}
	rc.run(t, "a599745016c57a948dded37896a8df7ddfd01a2357ec1d6753b3d45e3ffef79e")
}

// The same writes also go through QuicCoalescedPacket with a fixed
// identity and ECN value. Compare the final UDP payloads, including
// the reserialized Initial's chaos protection and datagram padding.
func TestCoalescedDataReference(t *testing.T) {
	var rc referenceCases
	enc := creatorKeys(t)
	for _, maximum := range []int{1200, 1230, 1250, 1452} {
		hellos := []int{0, 63, 64, 552, 1040, 1100, 1138, 1147, 1150, 1160, 1170, 1173, 1175, 1180, 1192, 1199, 1200, 1209, 1210, 1220, 1435, 1732, 1920, 2399, 2400, 2450, 3257, 4096, 8192}
		// Around the previous long header's SetSoftMaxPacketLength guard,
		// a short header with an entire tiny write may still fit.
		for spare := 24; spare <= 39; spare++ {
			hellos = append(hellos, maximum-119-spare)
		}
		// Lifting the soft limit can move Handshake into a fresh datagram.
		// Its remaining capacity is still available to the first 1-RTT packet.
		hellos = append(hellos, maximum-75, maximum-76, maximum-77, maximum-78)
		for _, hello := range hellos {
			for _, flight := range []struct{ handshake, request int }{
				{0, 0}, {0, 3}, {0, 31}, {0, 65}, {0, 200}, {0, 1452}, {0, 1453}, {0, 3000},
				{43, 0}, {43, 1}, {43, 3}, {43, 4}, {43, 8}, {43, 9}, {43, 60}, {43, 512}, {43, 2600},
				{63, 7}, {64, 8}, {65, 9}, {2000, 16},
			} {
				var writes []creatorWrite
				add := func(action int, id uint32, n int) {
					if n > 0 {
						writes = append(writes, creatorWrite{id: id, n: n, window: 1 << 20, action: action})
					}
				}
				add(2, 0, hello)
				add(3, 0, flight.handshake)
				if flight.handshake == 0 {
					add(1, 2, flight.request)
				} else {
					add(0, 2, flight.request)
				}
				if len(writes) >= 2 {
					rc.creator(t, enc, 4, maximum, 1, 0, 0, -1, writes...)
				}
			}
		}
	}
	rc.run(t, "abf44f2f9ebb2c130d9a712c5d5124e42350d1535ec9eb5278a86f340e68ced9")
}

func TestWriteWhileCoalescingBehindQueuedDatagram(t *testing.T) {
	s := activeTestSession(t)
	s.writer.forceWriteBlocked = false
	s.bufferedPackets.PushBack([]byte("older"))
	f := s.scopedPacketFlusher()
	defer f.clear()
	// CanWrite permits ACKs and probes even when a packet is queued.
	// GetSerializedPacketFate must keep them behind the queued datagram.
	if !s.canWrite(noRetransmittableData) || s.getSerializedPacketFate(application) != bufferPacket ||
		s.shouldGeneratePacket(hasRetransmittableData, notHandshake) {
		t.Fatal("queued datagram did not preserve ACK priority and ordering")
	}
	f.conn.coalescedPacket.length = 80
	s.writer = &chromiumPacketWriter{packet: []byte("pending")}
	if s.canWrite(noRetransmittableData) || s.canWrite(hasRetransmittableData) {
		t.Fatal("ignored a blocked socket while coalescing")
	}
	s.writer.packet = nil
	if !s.canWrite(hasRetransmittableData) || !s.shouldGeneratePacket(hasRetransmittableData, notHandshake) {
		t.Fatal("failed to fill a datagram after flushing the preceding one")
	}
	if string(s.popBufferedPacket()) != "older" {
		t.Fatal("lost the preceding datagram")
	}
}

func TestOnSerializedPacketAccountsForTruncatedAck(t *testing.T) {
	s := activeTestSession(t)
	a := &ackFrame{largestAcked: 600, packets: packetNumberQueue{{1, 2}, {500, 501}, {600, 601}}}
	base := s.packetCreator.prepareTestPacket(application, 2, 0)
	limit := base.packetSize() + authTagSize + s.framer.getIETFAckFrameSize(a) - 1
	p := s.packetCreator.prepareTestPacket(application, 2, limit)
	if !p.addFrame(a.quicFrame(), notRetransmission) {
		t.Fatal("ACK did not fit")
	}
	c := &s.coalescedPacket
	c.limit = uint16(limit)
	p.delegate = &s.quicConnection
	p.flushCurrentPacket()
	if s.err != nil {
		t.Fatal(s.err)
	}
	reserved := len(s.firstTestPacket())
	ok := s.flushCoalescedPacket()
	wire := s.firstTestPacket()
	info := s.sentPacketManager.unackedPackets.getTransmissionInfo(s.packetCreator.packet.packetNumber)
	if !ok || s.err != nil || len(wire) >= limit || len(wire) != reserved || c.length != 0 || info == nil || info.bytesSent != uint16(len(wire)) {
		t.Fatalf("reserved %d, coalesced %d, actual %d, sent %+v, err %v", limit, reserved, len(wire), info, s.err)
	}
}

func TestInitialAckReserializationBoundary(t *testing.T) {
	// QuicPacketCreator::SerializeCoalescedPacket from the pinned QUICHE.
	// The first encoding truncates an overlong ACK to whole ranges. During
	// reserialization that ACK reserves all available space again, so even
	// one additional padding byte can prevent the Initial from being rebuilt.
	for _, tc := range []struct {
		ranges      int
		pn          uint8
		firstLength [5]int
		result      [5]int
	}{
		{32, 1, [5]int{190, 190, 190, 190, 190}, [5]int{1247, 1248, 1249, 1250, 1251}},
		{32, 2, [5]int{191, 191, 191, 191, 191}, [5]int{1247, 1248, 1249, 1250, 1251}},
		{196, 1, [5]int{1011, 1011, 1011, 1011, 1011}, [5]int{1247, 1248, 1249, 1250, 1251}},
		{196, 2, [5]int{1012, 1012, 1012, 1012, 1012}, [5]int{1247, 1248, 1249, 1250, 1251}},
		{255, 1, [5]int{1246, 1246, 1246, 1246, 1251}, [5]int{0, 0, 0, 0, 1251}},
		{255, 2, [5]int{1247, 1247, 1247, 1247, 1247}, [5]int{1247, 0, 0, 0, 0}},
	} {
		for i, want := range tc.result {
			limit := 1247 + i
			s := activeTestSession(t)
			s.cryptoStream.state = handshakeStart
			s.sentPacketManager.handshakeFinished = false
			s.encryptionLevel = initial
			s.framer.encrypter[initial] = s.framer.encrypter[application]
			s.packetCreator.setMaxPacketLength(uint64(limit))
			s.coalescedPacket.limit = uint16(limit)
			m := &s.uberReceivedPacketManager.receivedPacketManagers[initialData]
			for j := 1; j <= tc.ranges; j++ {
				m.recordPacketReceived(&packetHeader{packetNumber: uint64(j) << 20}, s.stats.start)
			}
			p := s.packetCreator.prepareTestPacket(initial, tc.pn, limit)
			if !s.packetCreator.flushAckFrame(m.getUpdatedAckFrame(s.stats.start)) {
				t.Fatal("ACK did not fit")
			}
			p.delegate = &s.quicConnection
			p.flushCurrentPacket()
			if s.err != nil {
				t.Fatal(s.err)
			}
			s.writer = newChromiumPacketWriter(nil)
			length := int(s.coalescedPacket.length)
			ok := s.flushCoalescedPacket()
			wire := s.firstTestPacket()
			if length != tc.firstLength[i] || len(wire) != want || ok != (want != 0) || (s.err != nil) != (want == 0) || s.writer.finalWrite || s.coalescedPacket.length != 0 {
				t.Fatalf("ranges=%d pn=%d limit=%d initial=%d final=%d err=%v", tc.ranges, tc.pn, limit, length, len(wire), s.err)
			}
		}
	}
}

func TestCoalescedPacketLengthTransition(t *testing.T) {
	var c coalescedPacket
	packet := serializedPacket{}
	packet.encryptionLevel = handshake
	packet.encryptedBuffer = make([]byte, 1100)
	if !c.maybeCoalescePacket(&packet, 1200) || c.length != 1100 || c.limit != 1200 {
		t.Fatal("first packet did not set the datagram limit")
	}
	packet.encryptionLevel = application
	packet.encryptedBuffer = make([]byte, 32)
	if c.maybeCoalescePacket(&packet, 1150) || c.length != 1100 || c.limit != 1200 {
		t.Fatal("MTU decrease must flush the old datagram first")
	}
	packet.encryptionLevel = handshake
	if c.maybeCoalescePacket(&packet, 1300) || c.limit != 1300 || c.length != 1100 {
		t.Fatal("MTU increase precedes the duplicate encryption-level check")
	}
	packet.encryptionLevel = application
	packet.encryptedBuffer = make([]byte, 200)
	if !c.maybeCoalescePacket(&packet, 1300) || c.length != 1300 {
		t.Fatal("new datagram capacity was not available")
	}
	c.clear()
	packet.encryptionLevel = handshake
	packet.encryptedBuffer = make([]byte, 65530)
	if !c.maybeCoalescePacket(&packet, 65535) {
		t.Fatal("failed to fill wide packet")
	}
	packet.encryptionLevel = application
	packet.encryptedBuffer = make([]byte, 6)
	if c.maybeCoalescePacket(&packet, 65535) || c.length != 65530 {
		t.Fatal("packet lengths wrapped before comparison")
	}
}

func TestCachedAddressTokenDoesNotOverrideRetry(t *testing.T) {
	s := activeTestSession(t)
	token := []byte("initial")
	s.setSourceAddressTokenToSend(token)
	token[0] = '!'
	if string(s.packetCreator.getRetryToken(initial)) != "initial" || s.packetCreator.getRetryToken(handshake) != nil {
		t.Fatal("token ownership or level")
	}
	s.packetCreator.setRetryToken([]byte("retry"))
	s.setSourceAddressTokenToSend([]byte("stale"))
	if string(s.packetCreator.getRetryToken(initial)) != "retry" {
		t.Fatal("retry token overwritten")
	}
}

func TestPacketCreatorNumberAndLength(t *testing.T) {
	c := newPacketCreator("dest", newQuicFramer(), nil, nil)
	if c.packet.packetNumber != noPacketNumber || c.nextSendingPacketNumber() != firstSendingPacketNumber || c.packet.packetNumberLength != 1 {
		t.Fatal(c)
	}
	c.packet.packetNumber = 63
	c.updatePacketNumberLength(1, 0)
	if c.packet.packetNumberLength != 1 {
		t.Fatal("grew before 4*delta reached 256")
	}
	c.skipNPacketNumbers(1, 1, 0)
	if c.packet.packetNumber != 64 || c.packet.packetNumberLength != 2 {
		t.Fatal("skipped packet did not update the number length")
	}
	c.prepareTestPacket(application, 2, 1200)
	if c.nextSendingPacketNumber() != 65 || c.packet.packetNumber != 64 || c.packet.packetNumberLength != 2 {
		t.Fatal("packet size estimation assigned a number or lost its width")
	}
	if !c.addFrame(pingFrame{}.quicFrame(), notRetransmission) {
		t.Fatal("ping")
	}
	c.updatePacketNumberLength(65, 1)
	c.skipNPacketNumbers(1, 65, 1)
	if c.packet.packetNumber != 64 || c.packet.packetNumberLength != 2 {
		t.Fatal("queued frame changed packet number")
	}
	c.clearPacket()
	c.updatePacketNumberLength(65, 1<<14)
	if c.packet.packetNumberLength != 4 {
		t.Fatal(c.packet.packetNumberLength)
	}
	c.packet.packetNumber = ^uint64(0) - 1
	c.skipNPacketNumbers(2, 65, 1)
	if c.packet.packetNumber != ^uint64(0)-1 {
		t.Fatal("packet number wrapped")
	}
}

func TestSerializedPacketFrameAccounting(t *testing.T) {
	s := activeTestSession(t)
	p := s.packetCreator.prepareTestPacket(application, 1, 1200)
	a := &ackFrame{largestAcked: 3, packets: packetNumberQueue{{1, 4}}, ecnCounters: &ecnCounts{ect0: 3}}
	ackSize := s.framer.getIETFAckFrameSize(a)
	if !p.addFrame(a.quicFrame(), notRetransmission) ||
		!p.addFrame(streamFrame{streamID: 4, dataLength: 5}.quicFrame(), lossRetransmission) ||
		!p.addFrame(streamFrame{streamID: 4, offset: 5, dataLength: 9, fin: true}.quicFrame(), lossRetransmission) {
		t.Fatal("could not queue frames")
	}
	if !p.packet.hasAck || !p.packet.hasAckECN || p.packet.largestAcked != 3 || p.packet.hasCryptoHandshake || p.packet.transmissionType != lossRetransmission || p.packet.bytesNotRetransmitted != uint64(ackSize) {
		t.Fatalf("mixed packet %+v", p.packet)
	}
	if len(p.packet.nonretransmittableFrames) != 1 || p.packet.nonretransmittableFrames[0].ackFrame != a {
		t.Fatalf("missing application ACK: %+v", p.packet.nonretransmittableFrames)
	}
	if len(p.packet.retransmittableFrames) != 1 || p.packet.retransmittableFrames[0].streamFrame.dataLength != 14 || !p.packet.retransmittableFrames[0].streamFrame.fin {
		t.Fatalf("coalesced frame %+v", p.packet.retransmittableFrames)
	}
	if p.packetSize() != s.packetCreator.packetHeaderSize()+ackSize+2+14 || p.maxPlaintextSize != 1200-authTagSize {
		t.Fatal("lengths", p.packetSize(), p.maxPlaintextSize)
	}
	// ScopedSerializationFailureHandler drops the frame queue, but
	// quic_clear_packet_on_serialization_failure is off in this revision.
	p.delegate = &s.quicConnection
	s.writer = newChromiumPacketWriter(nil)
	if p.serializePacket(make([]byte, 1), false) || s.err == nil || s.writer.finalWrite || s.err.(*ConnectionError).internal != qFailedToSerializePacket ||
		p.hasPendingFrames() || len(p.packet.retransmittableFrames) != 1 {
		t.Fatal("incorrect packet state after failed serialization", s.err)
	}
	s = activeTestSession(t)
	p = s.packetCreator.prepareTestPacket(initial, 1, 1200)
	p.delegate = &s.quicConnection
	if p.addFrame(streamFrame{dataLength: 1}.quicFrame(), notRetransmission) || s.err == nil || s.err.(*ConnectionError).internal != qAttemptToSendUnencryptedStreamData {
		t.Fatal("attempted to send STREAM on Initial", s.err)
	}
}

func TestInitialCoalescingOwnsAckRanges(t *testing.T) {
	s := activeTestSession(t)
	s.framer.encrypter[initial] = s.framer.encrypter[application]
	p := s.packetCreator.prepareTestPacket(initial, 1, 1200)
	ack := &ackFrame{largestAcked: 4, packets: packetNumberQueue{{1, 5}}, ecnCounters: &ecnCounts{ect1: 1}}
	if !s.packetCreator.flushAckFrame(ack.quicFrame()) || !p.addFrame(pingFrame{}.quicFrame(), ptoRetransmission) {
		t.Fatal("queue")
	}
	p.delegate = &creatorWriter{creator: p, coalesce: true}
	c := coalescedPacket{limit: 1200}

	buffer := make([]byte, p.maxPacketLength)
	if !p.serializePacket(buffer, true) || !c.maybeCoalescePacket(&p.packet, c.limit) {
		t.Fatal("coalesce")
	}
	ack.largestAcked = 5
	ack.packets[0].hi = 6
	ack.ecnCounters.ect1 = 2
	original := *p
	p.packet.retransmittableFrames[0].typ = frameHandshakeDone
	p.clearPacket()
	saved := c.initialPacket.nonretransmittableFrames[0].ackFrame
	if saved.largestAcked != 4 || saved.packets.max() != 4 || saved.ecnCounters.ect1 != 1 || c.initialPacket.retransmittableFrames[0].typ != framePing {
		t.Fatal("coalesced Initial retained changed frame state", saved)
	}
	probe, ok := s.packetCreator.serializePathChallengeConnectivityProbingPacket(make([]byte, maxOutgoingPacketSize), pathFrameBuffer([]byte("12345678")))
	if !ok || probe.packetNumber != original.packet.packetNumber+1 {
		t.Fatal("missing intervening probe")
	}
	next := s.packetCreator.nextSendingPacketNumber()
	p.packet.packetNumberLength = 4
	p.packet.encryptionLevel = handshake
	writer := &creatorWriter{creator: p, coalesce: true}
	p.delegate = writer
	if p.reserializeInitialPacketInCoalescedPacket(c.initialPacket, 0, buffer[:1]) != 0 ||
		p.nextSendingPacketNumber() != next || p.packet.packetNumberLength != 4 || p.packet.encryptionLevel != handshake {
		t.Fatal("failed Initial reserialization changed the packet context")
	}
	if e, ok := writer.err.(*ConnectionError); !ok || e.internal != qFailedToSerializePacket || e.Reason != "Failed to SerializePacket." {
		t.Fatal("serialization failure did not reach the creator delegate", writer.err)
	}
	writer.err = nil
	n := s.packetCreator.serializeCoalescedPacket(&c, buffer)
	if n != 1200 || writer.err != nil || p.packet.packetNumberLength != 4 || p.packet.encryptionLevel != handshake {
		t.Fatalf("reserialize length=%d, error=%v", n, writer.err)
	}
	wire := buffer[:n]
	s.framer.decrypter[initial] = s.framer.encrypter[initial]
	header, _, _ := readPacket(t, s.framer, wire)
	if header.packetNumber != original.packet.packetNumber || s.packetCreator.nextSendingPacketNumber() != next {
		t.Fatalf("rebuilt Initial used %d, want %d with next number %d", header.packetNumber, original.packet.packetNumber, next)
	}
	original.delegate = &s.quicConnection
	if original.serializePacket(buffer, true) || s.err == nil || s.err.(*ConnectionError).internal != qFailedToSerializePacket {
		t.Fatal("serialized twice without clearing packet")
	}
	if s.packetCreator.nextSendingPacketNumber() != next {
		t.Fatal("failed duplicate serialization consumed a packet number")
	}
}

func TestCryptoRequiresProducerForChaos(t *testing.T) {
	random := &QuicheRandom{state: [4]uint64{1, 2, 3, 4}}
	q := newQuicFramer()
	q.encrypter[initial] = creatorKeys(t)
	creator := newPacketCreator("serverid", q, random, nil)
	p := creator.prepareTestPacket(initial, 1, 1200)
	if n, _ := creator.multiPacketChaosProtect(initial, 1600, 0); n != 0 {
		t.Fatal("split without a data producer")
	}
	if !p.addFrame(cryptoFrame{level: initial, dataLength: 2, dataBuffer: []byte("hi")}.quicFrame(), notRetransmission) {
		t.Fatal("crypto")
	}
	p.needsFullPadding = true
	before := random.state

	if !p.serializePacket(make([]byte, 1200), true) || len(p.packet.encryptedBuffer) != 1200 || before != random.state {
		t.Fatal("changed random state on direct CRYPTO serialization")
	}
}

func TestConsumeDataChecksWindowBeforeFIN(t *testing.T) {
	s := activeTestSession(t)
	s.writer.forceWriteBlocked = false
	st := s.createStream(0)
	st.sendBuffer.saveStreamData([]byte("test"))
	st.flowController.sendWindowOffset = 1
	s.packetCreator.prepareTestPacket(application, 1, 1200)
	s.packetCreator.delegate = &s.quicConnection
	if n, fin := s.packetCreator.consumeData(0, 4, 0, true); n != 1 || fin {
		t.Fatalf("consumed=%d FIN=%v", n, fin)
	}
	// SetTransmissionType precedes the packet or encryption level switch.
	// A retransmission can fill a new packet without consuming the send window.
	outer := s.captureFlusher(s.stats.start)
	s.packetCreator.setTransmissionType(lossRetransmission)
	nested := s.captureFlusher(s.stats.start)
	if wire := nested.capture(); len(wire) != 0 || s.err != nil {
		t.Fatalf("nested flush = %x, %v", wire, s.err)
	}
	s.packetCreator.prepareTestPacket(application, 1, 1200)
	s.packetCreator.delegate = &s.quicConnection
	if n, fin := s.packetCreator.consumeData(0, 4, 0, true); n != 4 || !fin {
		t.Fatalf("retransmit consumed=%d FIN=%v", n, fin)
	}
	if wire := outer.capture(); len(wire) == 0 || s.err != nil {
		t.Fatalf("outer flush = %x, %v", wire, s.err)
	}
	s.writer.forceWriteBlocked = false
	s.packetCreator.prepareTestPacket(application, 1, 1200)
	s.packetCreator.delegate = &s.quicConnection
	if n, fin := s.packetCreator.consumeData(0, 4, 0, true); n != 1 || fin {
		t.Fatalf("new write after retransmission consumed=%d FIN=%v", n, fin)
	}
}

func TestCoalescedPacketCiphertextLifetime(t *testing.T) {
	s := activeTestSession(t)
	s.sentPacketManager.handshakeFinished = false
	s.cryptoStream.state = handshakeStart
	s.encryptionLevel = initial
	s.framer.encrypter[initial] = s.framer.encrypter[application]
	s.framer.encrypter[handshake] = s.framer.encrypter[application]
	s.framer.decrypter[handshake] = s.framer.decrypter[application]
	c := &s.coalescedPacket
	c.limit = 1200
	for _, l := range []encryptionLevel{initial, handshake} {
		p := s.packetCreator.prepareTestPacket(l, 2, int(c.limit-c.length))
		s.cryptoStream.substreams[getPacketNumberSpace(l)].sendBuffer.saveStreamData([]byte("saved"))
		if s.err != nil {
			t.Fatal(s.err)
		}
		if !p.addFrame(cryptoFrame{level: l, dataLength: 5}.quicFrame(), notRetransmission) {
			t.Fatal("add")
		}
		p.delegate = &s.quicConnection
		p.flushCurrentPacket()
		if s.err != nil {
			t.Fatal(s.err)
		}
	}
	protected := bytes.Clone(c.encryptedBuffers[handshake])
	s.framer.discard(initial)
	s.framer.encrypter[handshake] = nil
	ok := s.flushCoalescedPacket()
	wire := s.firstTestPacket()
	if !ok || s.err != nil || !bytes.Equal(wire, protected) || c.containsPacketOfEncryptionLevel(initial) || c.containsPacketOfEncryptionLevel(handshake) || c.length != 0 || len(protected) == 0 || !s.writer.isWriteBlocked() {
		t.Fatal("failed to discard Initial while retaining protected Handshake", s.err)
	}
}

func TestSoftLimitOnlyRemovedFromEmptyPacket(t *testing.T) {
	s := activeTestSession(t)
	p := s.packetCreator.prepareTestPacket(application, 2, 1200)
	if !p.setSoftMaxPacketLength(p.packetSize()+authTagSize+2) || !p.hasRoomForStreamFrame(0, 0, 4) || int(p.maxPacketLength) != 1200 || p.hasSoftMaxPacketLength() {
		t.Fatal("empty packet did not recover its hard limit")
	}
	if !p.setSoftMaxPacketLength(p.packetSize()+authTagSize+3) || !p.addFrame(pingFrame{}.quicFrame(), notRetransmission) {
		t.Fatal("prefix")
	}
	var frame quicFrame
	if p.consumeDataToFillCurrentPacket(0, 4, 0, false, notRetransmission, &frame) || !p.hasSoftMaxPacketLength() {
		t.Fatal("extended a partially populated packet")
	}
}

func TestMaxPacketLengthChangeWithQueuedFrame(t *testing.T) {
	s := activeTestSession(t)
	old := s.MaxPacketLength()
	f := s.captureFlusher(s.stats.start)
	p := &s.packetCreator
	if p.packet.encryptionLevel != application || !p.addPaddedSavedFrame(pingFrame{}.quicFrame(), notRetransmission) {
		t.Fatal("failed to queue a PING")
	}
	s.SetMaxPacketLength(1220)
	s.SetMaxPacketLength(1200)
	if s.MaxPacketLength() != old || s.packetCreator.nextMaxPacketLength != 1200 || s.packetCreator.maxPlaintextSize != old-authTagSize {
		t.Fatal("length changed with a queued frame")
	}
	wire := f.capture()
	if s.err != nil || len(wire) != old {
		t.Fatal("previous packet", len(wire), s.err)
	}
	if s.MaxPacketLength() != 1200 || s.packetCreator.nextMaxPacketLength != 0 || s.packetCreator.maxPlaintextSize != 1200-authTagSize {
		t.Fatal("new limit not applied after delivery")
	}
	next := s.scopedPacketFlusher()
	defer next.clear()
	if p.maxPacketLength != 1200 || p.maxPlaintextSize != 1200-authTagSize {
		t.Fatal("packet creator retained stale limit")
	}
}

func TestCoalescedPacketOwnsNonInitialCiphertext(t *testing.T) {
	var c coalescedPacket
	var scratch [128]byte
	for _, level := range []encryptionLevel{application, earlyData, handshake} {
		data := scratch[:int(level)+1]
		for i := range data {
			data[i] = byte(level)
		}
		p := newSerializedPacket(uint64(level), 2, data, false)
		p.encryptionLevel = level
		if !c.maybeCoalescePacket(&p, 1200) {
			t.Fatal("failed to coalesce", level)
		}
	}
	// The serialized packet only borrows the writer's buffer.
	for i := range scratch {
		scratch[i] = 0
	}
	n, ok := c.copyEncryptedBuffers(scratch[:])
	if !ok || !bytes.Equal(scratch[:n], []byte{1, 1, 2, 2, 2, 3, 3, 3, 3}) {
		t.Fatalf("coalesced ciphertext %x", scratch[:n])
	}
}

func TestCoalescedCloseWithPendingApplicationPacket(t *testing.T) {
	s := activeTestSession(t)
	s.cryptoStream.state = handshakeComplete
	s.sentPacketManager.handshakeFinished = false
	s.framer.encrypter[handshake] = s.framer.encrypter[application]
	s.framer.decrypter[handshake] = s.framer.decrypter[application]
	s.writer = newChromiumPacketWriter(nil)
	f := s.scopedPacketFlusher()
	p := &s.packetCreator
	if p.packet.encryptionLevel != application || !p.addFrame(pingFrame{}.quicFrame(), notRetransmission) {
		t.Fatal("failed to queue application packet")
	}
	e := newConnectionCloseFrame(qInternalError, 0, "close", 0)
	s.closeWithError(e, sendConnectionClosePacket)
	f.flush()
	datagrams := s.writer.finalPackets()
	if len(datagrams) != 2 {
		t.Fatal("closing datagrams", len(datagrams))
	}

	// A pending short header packet is serialized before the Handshake
	// close, but has to follow it on the wire. The second short header
	// packet starts another datagram.
	k := testPeerFramer(s.framer)
	h, plain, rest := readPacket(t, k, datagrams[0])
	if h.getEncryptionLevel() != handshake || len(plain) == 0 || plain[0] != byte(fConnectionClose) || len(rest) == 0 {
		t.Fatal("missing handshake close")
	}
	h, plain, rest = readPacket(t, k, rest)
	if h.getEncryptionLevel() != application || len(rest) != 0 || !bytes.Equal(bytes.TrimLeft(plain, "\x00"), []byte{byte(fPing)}) {
		t.Fatalf("pending application packet %x", plain)
	}
	h, plain, rest = readPacket(t, k, datagrams[1])
	if h.getEncryptionLevel() != application || len(plain) == 0 || plain[0] != byte(fConnectionClose) || len(rest) != 0 {
		t.Fatal("missing application close")
	}
}

func TestMaxPacketLengthChangeWithEmptyPacket(t *testing.T) {
	for _, coalescing := range []bool{false, true} {
		for _, limit := range []int{1200, 1230, DefaultMaxPacketSize, maxOutgoingPacketSize} {
			s := activeTestSession(t)
			if coalescing {
				s.cryptoStream.state = handshakeComplete
			}
			f := s.captureFlusher(s.stats.start)
			p := &s.packetCreator
			if p.packet.encryptionLevel != application {
				t.Fatal("no packet")
			}
			s.SetMaxPacketLength(uint64(limit))
			if !p.addFrame(pingFrame{}.quicFrame(), notRetransmission) {
				t.Fatal("failed to queue a PING")
			}
			p.pendingPaddingBytes = uint64(p.bytesFreeForPadding())
			wire := f.capture()
			if s.err != nil || len(wire) != limit || s.stats.bytesSent != uint64(limit) {
				t.Errorf("coalescing %v, new limit %d, datagram %d, sent %d, s.err %v", coalescing, limit, len(wire), s.stats.bytesSent, s.err)
			}
		}
	}
}

func TestMaxPacketLengthChangeUnderSoftLimit(t *testing.T) {
	// In QUICHE, WritePacket can latch another soft limit in between
	// RemoveSoftMaxPacketLength and applying next_max_packet_length_.
	for _, coalescing := range []bool{false, true} {
		for _, queued := range []bool{false, true} {
			s := activeTestSession(t)
			if coalescing {
				s.cryptoStream.state = handshakeComplete
			}
			s.packetCreator.serverConnectionID = "abcdefgh"
			s.packetCreator.setEncrypter(application, creatorKeys(t))
			f := s.captureFlusher(s.stats.start)
			p := &s.packetCreator
			if p.packet.encryptionLevel != application || !p.setSoftMaxPacketLength(128) {
				t.Fatal("failed to apply soft limit")
			}
			want, next := 1200, DefaultMaxPacketSize
			digest := "d7a262dd56f663381bc72b9943bdb5252de6667c6841c6673e420900c4338b90"
			if !queued {
				s.SetMaxPacketLength(1200)
			}
			if !p.addFrame(pingFrame{}.quicFrame(), notRetransmission) {
				t.Fatal("failed to queue a PING")
			}
			p.pendingPaddingBytes = uint64(p.bytesFreeForPadding())
			if queued {
				s.SetMaxPacketLength(1200)
				want = 128
				digest = "cb47d35b77e55e091326965c9115cc5b1584b4e75a3398de258f30a53df4f285"
				if !coalescing {
					next = 1200
				}
			}
			if int(p.maxPacketLength) != want || p.maxPlaintextSize != want-authTagSize {
				t.Fatal("active packet", queued, int(p.maxPacketLength), p.maxPlaintextSize)
			}
			wire := f.capture()
			if s.err != nil || len(wire) != want || s.MaxPacketLength() != next || fmt.Sprintf("%x", sha256.Sum256(wire)) != digest {
				t.Fatalf("coalescing=%v queued=%v: len=%d next=%d hash=%x err=%v", coalescing, queued, len(wire), s.MaxPacketLength(), sha256.Sum256(wire), s.err)
			}
		}
	}
}

func TestCoalescingUpdatesPacketNumberLength(t *testing.T) {
	// QuicConnection::WritePacket updates the packet number length with
	// the *remaining* capacity. A fixed-width creator never does this.
	s := activeTestSession(t)
	s.cryptoStream.state = handshakeComplete
	f := s.scopedPacketFlusher()
	defer f.clear()
	p := &s.packetCreator
	if p.packet.packetNumberLength != 1 || !p.addFrame(pingFrame{}.quicFrame(), notRetransmission) {
		t.Fatal("initial packet")
	}
	p.pendingPaddingBytes = uint64(p.bytesFreeForPadding() - 64)
	p.flushCurrentPacket()
	if s.err != nil {
		t.Fatal(s.err)
	}
	if p.maxPacketLength != 64 || p.packet.packetNumberLength != 2 {
		t.Fatal("coalesced packet", p.maxPacketLength, p.packet.packetNumberLength)
	}
}

func TestMaxPacketLengthAfterPeerNegotiation(t *testing.T) {
	for _, peer := range []uint64{1200, 1201, 1230, 1249, 1250, 1452, maxVarInt} {
		s := activeTestSession(t)
		s.config().maxUDPPayloadSize.setReceivedValue(peer)
		s.setFromConfig(s.config())
		if s.err != nil {
			t.Fatal(s.err)
		}
		s.onPathMTUIncreased(DefaultMaxPacketSize)
		want := min(peer, DefaultMaxPacketSize)
		for _, state := range []handshakeState{handshakeComplete, handshakeConfirmed} {
			s.cryptoStream.state = state
			f := s.captureFlusher(s.stats.start)
			p := &s.packetCreator
			if p.packet.encryptionLevel != application || !p.addFrame(pingFrame{}.quicFrame(), notRetransmission) {
				t.Fatal("failed to queue a PING")
			}
			p.pendingPaddingBytes = uint64(p.bytesFreeForPadding())
			wire := f.capture()
			if s.err != nil || uint64(len(wire)) != want || uint64(s.MaxPacketLength()) != want {
				t.Fatal("negotiated packet size", peer, state, len(wire), s.MaxPacketLength(), s.err)
			}
		}
	}
}

// Wire fixtures use the same delegate as the standalone reference creator.
func (p *packetCreator) prepareTestPacket(level encryptionLevel, width uint8, limit int) *packetCreator {
	p.clearPacket()
	p.removeSoftMaxPacketLength()
	p.delegate = &creatorWriter{creator: p, budget: -1, window: maxStreamLength}
	p.packet.encryptionLevel = level
	p.packet.packetNumberLength = width
	if limit != 0 {
		if uint64(limit) < p.maxPacketLength {
			p.setSoftMaxPacketLength(limit)
		} else {
			p.setMaxPacketLength(uint64(limit))
		}
	}
	return p
}
