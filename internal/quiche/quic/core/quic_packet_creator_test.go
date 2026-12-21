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
}

func creatorKeys(t *testing.T) *packetCrypter {
	t.Helper()
	enc, err := createFromCipherSuite(tlsAES128GCMSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if enc.setKey(bytes.Repeat([]byte{1}, 16)) != nil || !enc.setIV(bytes.Repeat([]byte{2}, 12)) || enc.setHeaderProtectionKey(bytes.Repeat([]byte{3}, 16)) != nil {
		t.Fatal("test encrypter")
	}
	return enc
}

// Run the transport's buffered stream scheduler, not a model of its
// packet lengths. QUICHE's test producer serves identical bytes at
// arbitrary offsets, including offsets above the current address space.
// Each digest covers the entire packet after AEAD and header protection.
func (rc *referenceCases) creator(t *testing.T, enc *packetCrypter, mode, maximum, pn, soft, prefix, budget int, writes ...creatorWrite) {
	t.Helper()
	var in, out strings.Builder
	fmt.Fprintf(&in, "G %d %d %d %d %d %d %d", mode, maximum, pn, soft, prefix, budget, len(writes))
	level := [...]encryptionLevel{application, earlyData, initial, handshake}[mode]
	rnd := &quicheRandom{state: [4]uint64{1, 2, 3, 4}}
	creator := newPacketCreator(rnd, newQuicFramer(), "abcdefgh")
	s := &Session{streamMap: make(map[uint32]*Stream), savedConfig: newSavedConfig(initializeQuicConfig())}
	s.cryptoStream.encryptionEstablished = level == earlyData || level == application
	s.flowController = newFlowController(s, invalidStreamID, true, maxVarInt, 0, sessionReceiveWindowLimit, true, nil)
	s.visitor = s
	s.controlFrameManager = newControlFrameManager(s)
	s.sentPacketManager = newTestSentPacketManager(s, &s.stats)
	s.initTestAlarms()
	s.framer = creator.framer
	s.packetCreator = creator
	s.packetCreator.setMaxPacketLength(uint64(maximum))
	if err := s.onNewEncryptionKeyAvailable(level, enc); err != nil {
		t.Fatal(err)
	}
	s.framer.dataProducer = s
	crypto := &s.cryptoStream.substreams[getPacketNumberSpace(level)]
	release := s.ScopedPacketFlusher()
	for _, w := range writes {
		fmt.Fprintf(&in, " %d %d %d %d %d", w.id, w.off, w.n, bit(w.fin), w.window)
		data := make([]byte, w.n)
		for j := range data {
			data[j] = byte(uint64(w.id)*53 + w.off + uint64(j))
		}
		if level == initial || level == handshake {
			crypto.sendBuffer.streamBytesWritten = w.off
			crypto.sendBuffer.streamOffset = w.off
			crypto.sendBuffer.saveStreamData(data)
			continue
		}
		st := s.streamMap[w.id]
		if st == nil {
			st = newStream(w.id, s, false)
			st.flowController = newFlowController(s, w.id, false, w.window, 0, streamReceiveWindowLimit, s.flowController.autoTuneReceiveWindow, &s.flowController)
			st.sendBuffer.streamBytesWritten = w.off
			st.sendBuffer.streamOffset = w.off
			s.streamMap[w.id] = st
		}
		if st.sendBuffer.streamOffset != w.off {
			t.Fatalf("noncontiguous test data %s", in.String())
		}
		if err := st.WriteOrBufferData(data, w.fin); err != nil {
			t.Fatal(err)
		}
	}
	release()
	total, fins := 0, 0
	for first := true; budget != 0; first = false {
		p := &s.packetCreator.packet
		*p = s.packetCreator.startPacket(level, uint8(pn), maximum)
		if first && soft > 0 {
			p.setSoftMaxPacketLength(soft)
		}
		if first && prefix != 0 {
			var f quicFrame
			switch prefix {
			case -2:
				f = quicFrame{typ: fPathResponse, data: make([]byte, 8)}
			case -1:
				f = quicFrame{typ: fPing}
			default:
				f = quicFrame{typ: fPadding, value: uint64(prefix)}
			}
			if !p.addFrame(f, notRetransmission) {
				t.Fatalf("test prefix %s", in.String())
			}
		}
		if level == initial || level == handshake {
			b := &crypto.sendBuffer
			consumed, _ := s.packetCreator.consumeCryptoData(nil, crypto, b.streamOffset-b.streamBytesWritten, b.streamBytesWritten)
			b.onStreamDataConsumed(consumed)
		} else {
			// The creator reference delegates flow control to a fixed send
			// window. It has no session controller to enqueue BLOCKED frames.
			if s.controlFrameManager.willingToWrite() {
				for _, f := range s.controlFrameManager.testFrames() {
					if f.typ != fStreamDataBlocked && f.typ != fDataBlocked {
						t.Fatalf("unexpected control frame %x", f.typ)
					}
				}
				s.controlFrameManager = newControlFrameManager(s)
			}
			s.onCanWrite(&scopedPacketFlusher{conn: &s.quicConnection, current: p, coalesced: &s.coalescedPacket})
		}
		if len(p.queuedFrames) == 0 && p.encryptedBuffer == nil {
			// A soft limit too small for the first STREAM causes the current
			// datagram to finish. The next one starts with the hard limit.
			if p.hasSoftMaxPacketLength() {
				continue
			}
			if s.hasStreamWrites() || crypto.hasData() {
				t.Fatalf("stuck: %s", in.String())
			}
			break
		}
		if first && prefix == -2 && mode == 0 {
			p.needsFullPadding = true
		}
		if level != application {
			p.fate = coalescePacket
		}
		for _, f := range p.retransmittableFrames {
			if f.typ == fStream || f.typ == fCrypto {
				total += int(f.length)
				fins += bit(f.fin)
			}
		}

		if (p.encryptedBuffer == nil && !p.serializePacket(make([]byte, maximum), true)) || p.size != 0 || len(p.encryptedBuffer) == 0 {
			t.Fatalf("serialize %s, size %d, got %d", in.String(), p.size, len(p.encryptedBuffer))
		}
		wire := p.encryptedBuffer
		fmt.Fprintf(&out, "%d.%x ", len(wire), sha256.Sum256(wire))
		budget--
		if !s.hasStreamWrites() && !crypto.hasData() {
			break
		}
	}
	fmt.Fprintf(&out, "%d %d", total, fins)
	rc.check(in.String(), out.String())
}

func (c *cryptoSubstream) hasData() bool {
	return !c.middle.empty() || c.sendBuffer.hasPendingRetransmission() || c.sendBuffer.streamBytesWritten < c.sendBuffer.streamOffset
}

func TestPacketCreatorFrameRetries(t *testing.T) {
	// Compare the acceptance and ciphertext of 36 QuicPacketCreator
	// cases. Empty and full packets consult ShouldGeneratePacket.
	// A frame that fits in a pending packet does not.
	var rc referenceCases
	for _, padding := range []int{0, 4, -1} {
		for g, gate := range []string{"blocked", "paced", "open"} {
			for action, typ := range []uint64{fPathResponse, fAck, fMaxStreamData, fPing} {
				s := activeTestSession(t)
				s.packetCreator.serverConnectionID = "abcdefgh"
				s.packetCreator.setEncrypter(application, creatorKeys(t))
				s.setMaxPacketLength(1250)
				switch gate {
				case "blocked":
					s.writer = &chromiumPacketWriter{packet: []byte("pending")}
				case "paced":
					s.alarms.deadlines[sendSlot] = s.stats.start.Add(time.Second)
				}
				f := s.scopedPacketFlusher(make([]byte, 1250), s.stats.start)
				p := f.packetAtLevel(application)
				if padding != 0 && !p.addFrame(quicFrame{typ: fPadding, value: uint64(padding)}, notRetransmission) {
					t.Fatal("padding")
				}
				var ok bool
				switch typ {
				case fPathResponse:
					ok = p.addPathResponseFrame(make([]byte, 8))
				case fAck:
					ack := &ackFrame{largestAcked: 23, packets: packetNumberQueue{{23, 24}}}
					ok = s.packetCreator.flushAckFrame(quicFrame{typ: fAck, ack: ack})
				case fMaxStreamData:
					ok = s.packetCreator.consumeRetransmittableControlFrame(quicFrame{typ: typ, controlID: 1, id: 4, offset: 100})
				case fPing:
					ok = s.packetCreator.consumeRetransmittableControlFrame(quicFrame{typ: typ})
				}
				wire, err := f.flush()
				if err != nil {
					t.Fatal(err)
				}
				var out strings.Builder
				printWire := func(b []byte) {
					fmt.Fprintf(&out, "%d.%x ", len(b), sha256.Sum256(b))
				}
				if len(wire) > 0 {
					printWire(wire)
				}
				for !s.bufferedPackets.Empty() {
					printWire(s.writeQueuedPackets())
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
				s.packetCreator.random = &quicheRandom{state: [4]uint64{1, 2, 3, 4}}
				s.replaceInitialServerConnectionID("abcdefgh")
				s.packetCreator.setEncrypter(level, creatorKeys(t))
				s.setMaxPacketLength(1250)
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
					budget = 1
				}
				p := &s.packetCreator.packet
				*p = s.packetCreator.startPacket(level, 1, 1250)
				s.coalescedPacket.limit = 1250
				p.delegate, p.now = &s.quicConnection, s.stats.start
				if gate == "retry" {
					s.packetCreator.setTransmissionType(handshakeRetransmission)
				}
				var consumed uint64
				var fin, fast bool
				if level == initial || level == handshake {
					sub := &s.cryptoStream.substreams[getPacketNumberSpace(level)]
					sub.sendBuffer.saveStreamData(data)
					consumed, _ = s.packetCreator.consumeCryptoData(nil, sub, uint64(n), 0)
				} else {
					st := s.createStream(0)
					st.sendBuffer.saveStreamData(data)
					consumed, fin = s.packetCreator.consumeData(0, uint64(n), 0, true, &fast)
				}
				var out strings.Builder
				wire := s.coalescedPacket.direct
				if wire == nil {
					wire = s.coalescedPacket.encryptedBuffers[level]
				}
				if len(p.queuedFrames) != 0 {
					if level != application {
						p.fate = coalescePacket
					}

					if !p.serializePacket(make([]byte, 1250), true) {
						t.Fatal("serialize", mode, n, gate)
					}
					wire = p.encryptedBuffer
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
						creatorWrite{0, off, 4, false, window},
						creatorWrite{0, off + 4, n, true, window},
						creatorWrite{4, 0, 9, true, window})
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
					next := creatorWrite{4, 0, 9, true, window}
					if same {
						next = creatorWrite{0, uint64(n), 0, true, window}
					}
					rc.creator(t, key, mode, 1250, pn, 0, 0, -1, creatorWrite{0, 0, n, false, window}, next)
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
		w := creatorWrite{uint32(id), off, n, n == 0 || rng.Intn(2) == 0, window}
		if j%7 == 0 {
			w.window = uint64(rng.Intn(n + 1))
		}
		rc.creator(t, key, mode, maximum, pn, soft, prefix, budget, w, creatorWrite{8, 0, 17, true, window})
	}
	// In particular a FIN-only frame must not consume the exact remaining
	// header length. Try all the tiny residues of a coalesced datagram.
	for _, pn := range []int{1, 2, 4} {
		for space := 0; space <= 20; space++ {
			for _, n := range []int{0, 1, 63, 2000} {
				rc.creator(t, key, 0, 1250, pn, 25+pn+space, 0, -1, creatorWrite{0, 0, n, true, window}, creatorWrite{8, 0, 2, false, window})
				rc.creator(t, key, 0, 1250, pn, 0, 1250-25-pn-space, -1, creatorWrite{0, 0, n, true, window}, creatorWrite{8, 0, 2, false, window})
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
					rc.creator(t, key, mode, maximum, pn, 0, 0, -1, creatorWrite{0, 0, n, false, maxVarInt})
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
				count := 0
				if hello > 0 {
					count++
				}
				if flight.handshake > 0 {
					count++
				}
				if flight.request > 0 {
					count++
				}
				if count < 2 {
					continue
				}
				s := &Session{streamMap: make(map[uint32]*Stream), savedConfig: newSavedConfig(initializeQuicConfig())}
				s.visitor = s
				s.controlFrameManager = newControlFrameManager(s)
				s.cryptoStream.session = s
				s.cryptoStream.initialize(&s.cryptoStream.TLSClientHandshaker)
				s.framer = newQuicFramer()
				s.framer.visitor = &s.quicConnection
				s.framer.dataProducer = s
				s.lowestPacketSentInCurrentKeyPhase = noPacketNumber
				s.config().initialMaxStreamDataBytesUnidirectional.setReceivedValue(1 << 20)
				s.packetCreator = newPacketCreator(&quicheRandom{state: [4]uint64{1, 2, 3, 4}}, s.framer, "abcdefgh")
				s.packetCreator.setMaxPacketLength(uint64(maximum))
				s.sentPacketManager = newTestSentPacketManager(s, &s.stats)
				s.initTestAlarms()
				s.flowController = newFlowController(s, invalidStreamID, true, maxVarInt, 0, sessionReceiveWindowLimit, true, nil)
				var in, out strings.Builder
				fmt.Fprintf(&in, "G 4 %d 1 0 0 -1 %d", maximum, count)
				for _, spec := range []struct {
					action, n int
					level     encryptionLevel
				}{{2, hello, initial}, {3, flight.handshake, handshake}} {
					if spec.n == 0 {
						continue
					}
					if err := s.onNewEncryptionKeyAvailable(spec.level, enc); err != nil {
						t.Fatal(err)
					}
					data := make([]byte, spec.n)
					for i := range data {
						data[i] = byte(i)
					}
					s.cryptoStream.substreams[getPacketNumberSpace(spec.level)].sendBuffer.saveStreamData(data)
					fmt.Fprintf(&in, " %d 0 0 %d 0 1048576", spec.action, spec.n)
				}
				var st *Stream
				if flight.request > 0 {
					action, l := 1, earlyData
					if flight.handshake != 0 {
						action, l = 0, application
					}
					s.cryptoStream.encryptionEstablished = true
					if err := s.onNewEncryptionKeyAvailable(l, enc); err != nil {
						t.Fatal(err)
					}
					st = s.createStream(2)
					data := make([]byte, flight.request)
					for i := range data {
						data[i] = byte(2*53 + i)
					}
					if err := st.WriteOrBufferData(data, false); err != nil {
						t.Fatal(err)
					}
					fmt.Fprintf(&in, " %d 2 0 %d 0 1048576", action, flight.request)
				}
				for i := 0; ; i++ {
					if i > 24 {
						t.Fatal("coalesced packet did not terminate", in.String())
					}
					wire, err := s.quicConnection.onCanWrite(make([]byte, maximum), time.Unix(int64(i+1), 0))
					if err != nil {
						t.Fatalf("datagram %d: %v %s", i, err, in.String())
					}
					if len(wire) == 0 {
						break
					}
					fmt.Fprintf(&out, "%d.%x ", len(wire), sha256.Sum256(wire))
				}
				if st != nil && st.BufferedDataBytes() != 0 || s.cryptoStream.substreams[initialData].hasData() || s.cryptoStream.substreams[handshakeData].hasData() {
					t.Fatal("unsent data", in.String())
				}
				fmt.Fprintf(&out, "%d 0", hello+flight.handshake+flight.request)
				rc.check(in.String(), out.String())
			}
		}
	}
	rc.run(t, "abf44f2f9ebb2c130d9a712c5d5124e42350d1535ec9eb5278a86f340e68ced9")
}

func TestWriteWhileCoalescingBehindQueuedDatagram(t *testing.T) {
	s := activeTestSession(t)
	s.bufferedPackets.PushBack([]byte("older"))
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	defer f.clear()
	if s.canWrite(noRetransmittableData, s.stats.start) || f.packetAtLevel(application) != nil {
		t.Fatal("started a new datagram before draining the queue")
	}
	f.coalesced.length = 80
	s.writer = &chromiumPacketWriter{packet: []byte("pending")}
	if s.canWrite(noRetransmittableData, s.stats.start) || s.canWrite(hasRetransmittableData, s.stats.start) {
		t.Fatal("ignored a blocked socket while coalescing")
	}
	s.writer.packet = nil
	if !s.canWrite(hasRetransmittableData, s.stats.start) || f.packetAtLevel(application) == nil {
		t.Fatal("failed to fill a datagram after flushing the preceding one")
	}
	if string(s.writeQueuedPackets()) != "older" {
		t.Fatal("lost the preceding datagram")
	}
}

func TestOnSerializedPacketAccountsForTruncatedAck(t *testing.T) {
	s := activeTestSession(t)
	a := &ackFrame{largestAcked: 600, packets: packetNumberQueue{{1, 2}, {500, 501}, {600, 601}}}
	base := s.packetCreator.startPacket(application, 2, 0)
	limit := base.packetSize() + authTagSize + s.framer.getIETFAckFrameSize(a) - 1
	p := s.packetCreator.startPacket(application, 2, limit)
	if !p.addFrame(quicFrame{typ: fAck, ack: a}, notRetransmission) {
		t.Fatal("ACK did not fit")
	}
	c := &s.coalescedPacket
	c.limit = uint16(limit)
	if err := p.flushCurrentPacket(&s.quicConnection, s.stats.start); err != nil {
		t.Fatal(err)
	}
	reserved := c.length
	wire, err := s.flushCoalescedPacket()
	info := s.sentPacketManager.unackedPackets.getTransmissionInfo(s.packetCreator.packetNumber)
	if err != nil || len(wire) >= limit || len(wire) != int(reserved) || c.length != 0 || c.direct != nil || info == nil || info.bytesSent != uint16(len(wire)) {
		t.Fatalf("reserved %d, coalesced %d, actual %d, sent %+v, err %v", limit, reserved, len(wire), info, err)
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
			p := &s.packetCreator.packet
			*p = s.packetCreator.startPacket(initial, tc.pn, limit)
			if !s.packetCreator.flushAckFrame(m.getUpdatedAckFrame(s.stats.start)) {
				t.Fatal("ACK did not fit")
			}
			if err := p.flushCurrentPacket(&s.quicConnection, s.stats.start); err != nil {
				t.Fatal(err)
			}
			length := int(s.coalescedPacket.length)
			wire, err := s.flushCoalescedPacket()
			if length != tc.firstLength[i] || len(wire) != want || (err != nil) != (want == 0) || s.silent != (want == 0) || s.coalescedPacket.length != 0 {
				t.Fatalf("ranges=%d pn=%d limit=%d initial=%d final=%d err=%v", tc.ranges, tc.pn, limit, length, len(wire), err)
			}
		}
	}
}

func TestCoalescedPacketLengthTransition(t *testing.T) {
	var c coalescedPacket
	packet := packetBuilder{}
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
	c := newPacketCreator(nil, newQuicFramer(), "dest")
	if c.packetNumber != noPacketNumber || c.nextSendingPacketNumber() != firstSendingPacketNumber || c.packetNumberLength != 1 {
		t.Fatal(c)
	}
	c.packetNumber = 63
	c.updatePacketNumberLength(1, 0)
	if c.packetNumberLength != 1 {
		t.Fatal("grew before 4*delta reached 256")
	}
	c.skipNPacketNumbers(1, 1, 0)
	if c.packetNumber != 64 || c.packetNumberLength != 2 {
		t.Fatal("skipped packet did not update the number length")
	}
	c.packet = c.startPacket(application, 2, 1200)
	if c.packet.packetNumber != noPacketNumber || c.packetNumber != 64 || c.packet.packetNumberLength != 2 {
		t.Fatal("packet size estimation assigned a number or lost its width")
	}
	if !c.packet.addFrame(quicFrame{typ: fPing}, notRetransmission) {
		t.Fatal("ping")
	}
	c.updatePacketNumberLength(65, 1)
	c.skipNPacketNumbers(1, 65, 1)
	if c.packetNumber != 64 || c.packetNumberLength != 2 {
		t.Fatal("queued frame changed packet number")
	}
	c.packet = packetBuilder{}
	c.updatePacketNumberLength(65, 1<<14)
	if c.packetNumberLength != 4 {
		t.Fatal(c.packetNumberLength)
	}
	c.packetNumber = ^uint64(0) - 1
	c.skipNPacketNumbers(2, 65, 1)
	if c.packetNumber != ^uint64(0)-1 {
		t.Fatal("packet number wrapped")
	}
}

func TestSerializedPacketFrameAccounting(t *testing.T) {
	s := activeTestSession(t)
	p := s.packetCreator.startPacket(application, 1, 1200)
	a := &ackFrame{largestAcked: 3, packets: packetNumberQueue{{1, 4}}, ecnCounters: &ecnCounts{ect0: 3}}
	ackSize := s.framer.getIETFAckFrameSize(a)
	if !p.addFrame(quicFrame{typ: fAck, ack: a}, notRetransmission) ||
		!p.addFrame(quicFrame{typ: fStream, id: 4, dataLength: 5}, lossRetransmission) ||
		!p.addFrame(quicFrame{typ: fStream, id: 4, offset: 5, dataLength: 9, fin: true}, lossRetransmission) {
		t.Fatal("could not queue frames")
	}
	if !p.hasAck || !p.hasAckECN || p.largestAcked != 3 || p.hasCryptoHandshake || p.transmissionType != lossRetransmission || p.bytesNotRetransmitted != uint64(ackSize) {
		t.Fatalf("mixed packet %+v", p.serializedPacket)
	}
	if len(p.retransmittableFrames) != 1 || p.retransmittableFrames[0].length != 14 || !p.retransmittableFrames[0].fin {
		t.Fatalf("coalesced frame %+v", p.retransmittableFrames)
	}
	if p.packetSize() != s.packetCreator.packetHeaderSize(application, 1)+ackSize+2+14 || p.maxPlaintextSize != 1200-authTagSize {
		t.Fatal("lengths", p.packetSize(), p.maxPlaintextSize)
	}
	p = s.packetCreator.startPacket(initial, 1, 1200)
	if p.addFrame(quicFrame{typ: fStream, dataLength: 1}, notRetransmission) || p.err == nil || p.err.(*ConnectionError).internal != qAttemptToSendUnencryptedStreamData {
		t.Fatal("attempted to send STREAM on Initial", p.err)
	}
}

func TestInitialCoalescingOwnsAckRanges(t *testing.T) {
	s := activeTestSession(t)
	s.framer.encrypter[initial] = s.framer.encrypter[application]
	s.packetCreator.packet = s.packetCreator.startPacket(initial, 1, 1200)
	ack := &ackFrame{largestAcked: 4, packets: packetNumberQueue{{1, 5}}, ecnCounters: &ecnCounts{ect1: 1}}
	if !s.packetCreator.flushAckFrame(quicFrame{typ: fAck, ack: ack}) || !s.packetCreator.packet.addFrame(quicFrame{typ: fPing}, ptoRetransmission) {
		t.Fatal("queue")
	}
	p := s.packetCreator.packet
	s.packetCreator.packet = packetBuilder{}
	p.fate = coalescePacket
	c := coalescedPacket{limit: 1200}

	if !p.serializePacket(c.getPacketBuffer(p.limit), true) || !c.maybeCoalescePacket(&p, c.limit) {
		t.Fatal("coalesce")
	}
	ack.largestAcked = 5
	ack.packets[0].hi = 6
	ack.ecnCounters.ect1 = 2
	p.queuedFrames[1].typ = fHandshakeDone
	saved := c.initialPacket.nonretransmittableFrames[0].ack
	if saved.largestAcked != 4 || saved.packets.max() != 4 || saved.ecnCounters.ect1 != 1 || c.initialPacket.queuedFrames[0].typ != fPing {
		t.Fatal("coalesced Initial retained changed frame state", saved)
	}
	probe, ok := s.packetCreator.serializePathChallengeConnectivityProbingPacket(make([]byte, 1200), []byte("12345678"))
	if !ok || probe.packetNumber != p.packetNumber+1 {
		t.Fatal("missing intervening probe")
	}
	next := s.packetCreator.nextSendingPacketNumber()
	if _, ok := s.packetCreator.reserializeInitialPacketInCoalescedPacket(c.initialPacket, 0, c.buffer[:1]); ok || s.packetCreator.nextSendingPacketNumber() != next {
		t.Fatal("failed Initial reserialization changed the packet number")
	}
	wire, err := s.packetCreator.serializeCoalescedPacket(&c, c.buffer)
	if err != nil || len(wire) != 1200 {
		t.Fatalf("reserialize length=%d err=%v", len(wire), err)
	}
	s.framer.decrypter[initial] = s.framer.encrypter[initial]
	header, _, _ := readPacket(t, s.framer, wire)
	if header.packetNumber != p.packetNumber || s.packetCreator.nextSendingPacketNumber() != next {
		t.Fatalf("rebuilt Initial used %d, want %d with next number %d", header.packetNumber, p.packetNumber, next)
	}
	if p.serializePacket(c.buffer, true) || p.err == nil || p.err.(*ConnectionError).internal != qFailedToSerializePacket {
		t.Fatal("serialized twice without clearing packet")
	}
	if s.packetCreator.nextSendingPacketNumber() != next {
		t.Fatal("failed duplicate serialization consumed a packet number")
	}
}

func TestCryptoRequiresProducerForChaos(t *testing.T) {
	random := &quicheRandom{state: [4]uint64{1, 2, 3, 4}}
	q := newQuicFramer()
	q.encrypter[initial] = creatorKeys(t)
	creator := newPacketCreator(random, q, "serverid")
	p := &creator.packet
	*p = creator.startPacket(initial, 1, 1200)
	if _, ok := creator.multiPacketChaosProtect(nil, 1600, 0); ok {
		t.Fatal("split without a data producer")
	}
	if !p.addFrame(quicFrame{typ: fCrypto, level: initial, dataLength: 2, data: []byte("hi")}, notRetransmission) {
		t.Fatal("crypto")
	}
	p.needsFullPadding = true
	before := random.state

	if !p.serializePacket(make([]byte, 1200), true) || len(p.encryptedBuffer) != 1200 || before != random.state {
		t.Fatal("changed random state on direct CRYPTO serialization")
	}
}

func TestConsumeDataChecksWindowBeforeFIN(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.sendBuffer.saveStreamData([]byte("test"))
	st.flowController.sendWindowOffset = 1
	p := &s.packetCreator.packet
	*p = s.packetCreator.startPacket(application, 1, 1200)
	var fast bool
	if n, fin := s.packetCreator.consumeData(0, 4, 0, true, &fast); n != 1 || fin {
		t.Fatalf("consumed=%d FIN=%v", n, fin)
	}
	// SetTransmissionType precedes the packet or encryption level switch.
	// A retransmission can fill a new packet without consuming the send window.
	outer := s.scopedPacketFlusher(nil, s.stats.start)
	s.packetCreator.setTransmissionType(lossRetransmission)
	nested := s.scopedPacketFlusher(nil, s.stats.start)
	if wire, err := nested.flush(); len(wire) != 0 || err != nil {
		t.Fatalf("nested flush = %x, %v", wire, err)
	}
	*p = s.packetCreator.startPacket(application, 1, 1200)
	if n, fin := s.packetCreator.consumeData(0, 4, 0, true, &fast); n != 4 || !fin {
		t.Fatalf("retransmit consumed=%d FIN=%v", n, fin)
	}
	if wire, err := outer.flush(); len(wire) == 0 || err != nil {
		t.Fatalf("outer flush = %x, %v", wire, err)
	}
	*p = s.packetCreator.startPacket(application, 1, 1200)
	if n, fin := s.packetCreator.consumeData(0, 4, 0, true, &fast); n != 1 || fin {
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
		p := s.packetCreator.startPacket(l, 2, int(c.limit-c.length))
		if err := s.cryptoStream.writeCryptoData(l, []byte("saved")); err != nil {
			t.Fatal(err)
		}
		if !p.addFrame(quicFrame{typ: fCrypto, level: l, dataLength: 5}, notRetransmission) {
			t.Fatal("add")
		}
		if err := p.flushCurrentPacket(&s.quicConnection, s.stats.start); err != nil {
			t.Fatal(err)
		}
	}
	protected := bytes.Clone(c.encryptedBuffers[handshake])
	s.framer.discard(initial)
	s.framer.encrypter[handshake] = nil
	wire, err := s.flushCoalescedPacket()
	if err != nil || !bytes.Equal(wire, protected) || c.containsPacketOfEncryptionLevel(initial) || c.containsPacketOfEncryptionLevel(handshake) || c.length != 0 || len(protected) == 0 || c.buffer != nil {
		t.Fatal("failed to discard Initial while retaining protected Handshake", err)
	}
}

func TestSoftLimitOnlyRemovedFromEmptyPacket(t *testing.T) {
	s := activeTestSession(t)
	p := s.packetCreator.startPacket(application, 2, 1200)
	if !p.setSoftMaxPacketLength(p.packetSize()+authTagSize+2) || !p.hasRoomForStreamFrame(0, 0, 4) || p.limit != 1200 || p.hasSoftMaxPacketLength() {
		t.Fatal("empty packet did not recover its hard limit")
	}
	if !p.setSoftMaxPacketLength(p.packetSize()+authTagSize+3) || !p.addFrame(quicFrame{typ: fPing}, notRetransmission) {
		t.Fatal("prefix")
	}
	if n, ok := p.consumeDataToFillCurrentPacket(0, 4, 0, false, notRetransmission); n != 0 || ok || !p.hasSoftMaxPacketLength() {
		t.Fatal("extended a partially populated packet")
	}
}

func TestMaxPacketLengthChangeWithQueuedFrame(t *testing.T) {
	s := activeTestSession(t)
	old := s.maxPacketLength()
	f := s.scopedPacketFlusher(make([]byte, old), s.stats.start)
	p := f.packetAtLevel(application)
	if p == nil || !p.addPaddedSavedFrame(quicFrame{typ: fPing}, notRetransmission) {
		t.Fatal("failed to queue a PING")
	}
	s.setMaxPacketLength(1220)
	s.setMaxPacketLength(1200)
	if s.maxPacketLength() != old || s.packetCreator.nextMaxPacketLength != 1200 || s.packetCreator.maxPlaintextSize != old-authTagSize {
		t.Fatal("length changed with a queued frame")
	}
	wire, err := f.flush()
	if err != nil || len(wire) != old {
		t.Fatal("previous packet", len(wire), err)
	}
	if s.maxPacketLength() != 1200 || s.packetCreator.nextMaxPacketLength != 0 || s.packetCreator.maxPlaintextSize != 1200-authTagSize {
		t.Fatal("new limit not applied after delivery")
	}
	p2, ok := s.startPacket(application, 1200)
	if !ok || p2.limit != 1200 || p2.maxPlaintextSize != 1200-authTagSize {
		t.Fatal("packet builder retained stale limit")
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
		p := packetBuilder{serializedPacket: newSerializedPacket(uint64(level), 2, data, false)}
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
	f := s.scopedPacketFlusher(nil, s.stats.start)
	p := f.packetAtLevel(application)
	if p == nil || !p.addFrame(quicFrame{typ: fPing}, notRetransmission) {
		t.Fatal("failed to queue application packet")
	}
	f.prepareForConnectionClose()
	e := newConnectionCloseFrame(qInternalError, 0, "close", 0)
	s.fail(e, false)
	datagrams := s.sendConnectionClosePacket(e, make([]byte, maxOutgoingPacketSize), s.stats.start)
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
		for _, limit := range []int{1200, 1230, defaultMaxPacketSize, maxOutgoingPacketSize} {
			s := activeTestSession(t)
			if coalescing {
				s.cryptoStream.state = handshakeComplete
			}
			f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
			p := f.packetAtLevel(application)
			if p == nil {
				t.Fatal("no packet")
			}
			s.setMaxPacketLength(uint64(limit))
			if !p.addFrame(quicFrame{typ: fPing}, notRetransmission) {
				t.Fatal("failed to queue a PING")
			}
			p.pendingPaddingBytes = maxOutgoingPacketSize
			wire, err := f.flush()
			if err != nil || len(wire) != limit || s.stats.bytesSent != uint64(limit) {
				t.Errorf("coalescing %v, new limit %d, datagram %d, sent %d, err %v", coalescing, limit, len(wire), s.stats.bytesSent, err)
			}
		}
	}
}

func TestMaxPacketLengthChangeUnderSoftLimit(t *testing.T) {
	for _, queued := range []bool{false, true} {
		s := activeTestSession(t)
		s.cryptoStream.state = handshakeComplete
		f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
		p := f.packetAtLevel(application)
		if p == nil || !p.setSoftMaxPacketLength(128) {
			t.Fatal("failed to apply soft limit")
		}
		want, next := 1200, defaultMaxPacketSize
		if !queued {
			s.setMaxPacketLength(1200)
		}
		if !p.addFrame(quicFrame{typ: fPing}, notRetransmission) {
			t.Fatal("failed to queue a PING")
		}
		p.pendingPaddingBytes = maxOutgoingPacketSize
		if queued {
			s.setMaxPacketLength(1200)
			want, next = 128, 1200
		}
		if p.limit != want || p.maxPlaintextSize != want-authTagSize {
			t.Fatal("active packet", queued, p.limit, p.maxPlaintextSize)
		}
		wire, err := f.flush()
		if err != nil || len(wire) != want || s.maxPacketLength() != next {
			t.Fatal("soft limit removal", queued, len(wire), s.maxPacketLength(), err)
		}
	}
}

func TestMaxPacketLengthAfterPeerNegotiation(t *testing.T) {
	for _, peer := range []uint64{1200, 1201, 1230, 1249, 1250, 1452, maxVarInt} {
		s := activeTestSession(t)
		s.config().maxUDPPayloadSize.setReceivedValue(peer)
		if err := s.setFromConfig(s.config()); err != nil {
			t.Fatal(err)
		}
		s.onPathMTUIncreased(defaultMaxPacketSize)
		want := minBytes(peer, defaultMaxPacketSize)
		for _, state := range []handshakeState{handshakeComplete, handshakeConfirmed} {
			s.cryptoStream.state = state
			f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
			p := f.packetAtLevel(application)
			if p == nil || !p.addFrame(quicFrame{typ: fPing}, notRetransmission) {
				t.Fatal("failed to queue a PING")
			}
			p.pendingPaddingBytes = maxOutgoingPacketSize
			wire, err := f.flush()
			if err != nil || uint64(len(wire)) != want || uint64(s.maxPacketLength()) != want {
				t.Fatal("negotiated packet size", peer, state, len(wire), s.maxPacketLength(), err)
			}
		}
	}
}
