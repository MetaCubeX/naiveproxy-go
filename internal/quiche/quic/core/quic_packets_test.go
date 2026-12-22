package core

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
)

func TestPacketNumbers(t *testing.T) {
	var rc referenceCases
	rnd := rand.New(rand.NewSource(58))
	for _, n := range []int{1, 2, 3, 4, 6} {
		epoch := uint64(1) << (8 * n)
		for _, base := range []uint64{noPacketNumber, 0, 1, epoch/2 - 1, epoch / 2, epoch - 1, epoch, epoch + 1, 2*epoch - 3, maxVarInt - 100} {
			for _, v := range []uint64{0, 1, epoch/2 - 1, epoch / 2, epoch/2 + 1, epoch - 2, epoch - 1} {
				rc.check(fmt.Sprint("N ", n, " ", base, " ", v), calculatePacketNumberFromWire(n, base, v), getMinPacketNumberLength(v))
			}
		}
		for i := 0; i < 512; i++ {
			base, v := rnd.Uint64()&maxVarInt, rnd.Uint64()&(epoch-1)
			rc.check(fmt.Sprint("N ", n, " ", base, " ", v), calculatePacketNumberFromWire(n, base, v), getMinPacketNumberLength(v))
		}
	}
	rc.run(t, "a8bca9c044e2476fc7a11c6b6a0bdfd348535542173355058f0bb43150d7f2a3")
}

func TestPacketHeader(t *testing.T) {
	var rc referenceCases
	q := newQuicFramer()
	check := func(packet []byte, expected int) {
		input := fmt.Sprint("H ", expected, " ", hexStr(packet))
		r := newReader(packet)
		var h packetHeader
		q.expectedClientConnectionIDLength = uint8(expected)
		if !q.processIETFPacketHeader(&r, &h) {
			rc.check(input, 0, q.detailedError)
		} else {
			rc.check(input, 1, int(h.longPacketType), r.BytesRemaining(), len(h.destinationConnectionID), len(h.sourceConnectionID), len(h.retryToken), bit(h.spinBit))
		}
	}
	rnd := rand.New(rand.NewSource(53))
	for _, s := range []string{"", "41030405", "60010203040506070809", "c000000001088394c8f03e5157080000449e00000002", "d000000001000101", "e0000000010201020000", "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba", "8200000000000000000001"} {
		b := unhex(t, s)
		for i := 0; i <= len(b); i++ {
			check(b[:i], 0)
			check(b[:i], 8)
		}
	}
	for i := 0; i < 4096; i++ {
		b := make([]byte, rnd.Intn(90)+7)
		rnd.Read(b)
		if b[0]&flagLongHeader != 0 {
			b[1], b[2], b[3], b[4] = 0, 0, 0, byte(rnd.Intn(2))
			b[5] = byte(rnd.Intn(24))
			pos := 6 + int(b[5])
			if pos < len(b) {
				b[pos] = byte(rnd.Intn(24))
			}
		}
		check(b, rnd.Intn(21))
	}
	rc.run(t, "1d0b16033bbf9b50b93b6ec3f79777ff238cd2d8af65960345f2c348d3d66fc2")
}

// Give the simulated peer its own connection and TLS state. Packet
// protectors are immutable once installed. Updates replace them.
func testPeerFramer(src *quicFramer) *quicFramer {
	s := &Session{}
	s.savedConfig = newSavedConfig(testQuicConfig())
	s.visitor = s
	s.framer = newQuicFramer()
	s.sentPacketManager = newTestSentPacketManager(s, &s.stats)
	s.initTestAlarms()
	if src != nil {
		*s.framer = *src
		s.cryptoStream.TLSClientHandshaker = src.testConnection().visitor.cryptoStream.TLSClientHandshaker
	}
	s.cryptoStream.session = s
	s.cryptoStream.tlsConnection.delegate = &s.cryptoStream.TLSClientHandshaker
	s.framer.visitor = &s.quicConnection
	s.defaultPath.serverConnectionID = "abcdefgh"
	s.packetCreator = newPacketCreator("abcdefgh", s.framer, nil, &s.quicConnection)
	s.supportKeyUpdateForConnection = true
	s.framer.setKeyUpdateSupportForConnection(true)
	s.lowestPacketSentInCurrentKeyPhase = noPacketNumber
	return s.framer
}

func (q *quicFramer) testConnection() *quicConnection {
	return q.visitor.(*quicConnection)
}

func (q *quicFramer) takeTestCoalescedPacket() []byte {
	if q.visitor == nil {
		return nil
	}
	packets := &q.testConnection().receivedCoalescedPackets
	if packets.Empty() {
		return nil
	}
	packet := *packets.Front()
	packets.PopFront()
	return packet
}

func readPacket(t *testing.T, k *quicFramer, data []byte) (h packetHeader, plain, remaining []byte) {
	t.Helper()
	r := newReader(data)
	if !k.processIETFPacketHeader(&r, &h) {
		t.Fatal(k.detailedError)
	}
	if !k.maybeProcessIETFLength(&r, &h) {
		t.Fatal(k.detailedError)
	}
	remaining = k.takeTestCoalescedPacket()
	l := h.getEncryptionLevel()
	ad, ok := removeHeaderProtection(&r, &h, k.largestDecryptedPacketNumbers[getPacketNumberSpace(l)], k.decrypter[l], &h.packetNumber, make([]byte, maxIncomingPacketSize))
	if !ok {
		t.Fatal("HP")
	}
	var decryptedLevel encryptionLevel
	plain, ok = k.decryptPayload(r.ReadRemainingPayload(), ad, &h, make([]byte, len(data)), &decryptedLevel)
	if k.testConnection().err != nil {
		t.Fatal(k.testConnection().err)
	}
	if ok {
		if decryptedLevel != l {
			t.Fatalf("decrypted level %v, want %v", decryptedLevel, l)
		}
		updateMaxPacketNumber(&k.largestDecryptedPacketNumbers[getPacketNumberSpace(decryptedLevel)], h.packetNumber)
	}
	return
}

// RFC 9001 A.2-A.5. Check whole protected packets as well as their fields.
func TestPacketVectors(t *testing.T) {
	cid := connectionID(unhex(t, "8394c8f03e515708"))
	k := testPeerFramer(nil)
	if err := k.testConnection().installInitialCrypters(cid); err != nil {
		t.Fatal(err)
	}
	frame := unhex(t, `060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
		04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
		616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
		04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
		baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
		0d0010000e0403050306030203080408 050806002d00020101001c0002400100
		3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
		75300901100f088394c8f03e51570806 048000ffff`)
	h := packetHeader{form: ietfLongHeaderPacket, versionFlag: true, destinationConnectionIDIncluded: connectionIDPresent, sourceConnectionIDIncluded: connectionIDPresent, destinationConnectionID: cid, longPacketType: initialPacket, typeByte: flagLongHeader, packetNumberLength: 4, packetNumber: 2, lengthLength: 2, retryTokenLengthLength: 1}
	q := newQuicFramer()
	dst, ok := q.buildTestPacket(make([]byte, 1200), &h, []quicFrame{
		cryptoFrame{dataLength: uint16(len(frame[4:])), dataBuffer: frame[4:]}.quicFrame(),
		paddingFrame{numPaddingBytes: -1}.quicFrame(),
	}, k.encrypter[initial], false)
	if !ok || !bytes.Equal(dst, unhex(t, `c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
		d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
		1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
		8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
		30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
		457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
		4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
		4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
		485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
		059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
		7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
		9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
		be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
		68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
		c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
		f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
		291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
		25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
		14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
		ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
		e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
		c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
		203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
		cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
		fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
		a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
		90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
		162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
		40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
		6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
		8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
		be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
		54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
		760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
		f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
		056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
		7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
		e221af44860018ab0856972e194cd934`)) {
		t.Fatalf("client packet %x", dst)
	}
	server := unhex(t, `cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
		5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
		dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
		022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
		2158407dd074ee`)
	first, plain, rest := readPacket(t, k, append(bytes.Clone(server), server...))
	if first.packetNumber != 1 || first.packetNumberLength != 2 || !bytes.Equal(plain, unhex(t, `02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
		88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
		0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
		020304`)) || !bytes.Equal(rest, server) {
		t.Fatalf("server packet %v %x %x", first, plain, rest)
	}
	_, _, rest = readPacket(t, k, append(bytes.Clone(server), unhex(t, "e000000001010100")...))
	if len(rest) != 0 {
		t.Fatal("wrong destination ID")
	}
	retry := unhex(t, "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
	r := newReader(retry)
	if !q.processIETFPacketHeader(&r, &h) || h.longPacketType != retryPacket {
		t.Fatal(q.detailedError)
	}
	s := activeTestSession(t)
	s.replaceInitialServerConnectionID(cid)
	if processed := s.framer.processRetryPacket(&r, &h); s.err != nil || !processed || !s.framer.dropIncomingRetryPackets ||
		string(s.packetCreator.retryToken) != "token" || s.packetCreator.serverConnectionID != h.sourceConnectionID || s.getOriginalDestinationConnectionID() != cid || s.retrySourceConnectionID == nil || *s.retrySourceConnectionID != h.sourceConnectionID {
		t.Fatalf("retry: processed=%v err=%v", processed, s.err)
	}
	if processed := s.framer.processRetryPacket(&r, &h); !processed || s.err != nil {
		t.Fatalf("second retry not ignored: %v", s.err)
	}
	secret := unhex(t, "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
	k.testConnection().visitor.cryptoStream.tlsHandshaker.setWriteSecret(application, testChaCha20, secret)
	if k.testConnection().err != nil {
		t.Fatal(k.testConnection().err)
	}
	// RFC 9001 A.5 supplies a three-byte packet number. QUICHE accepts that
	// width from a peer but never chooses it for its own packet creator.
	dst = make([]byte, 21)
	copy(dst, unhex(t, "4200bff401"))
	q.lastWrittenPacketNumberLength = 3
	q.encrypter[application] = k.encrypter[application]
	dst, ok = q.encryptInPlace(application, 654360564, 4, 5, dst)
	if !ok || !bytes.Equal(dst, unhex(t, "4cfe4189655e5cd55c41f69080575d7999c25a5bfb")) {
		t.Fatalf("short packet %x", dst)
	}
}

func TestPacketHeaderState(t *testing.T) {
	q := newQuicFramer()
	creator := newPacketCreator("dest", q, nil, nil)
	creator.clientConnectionID = "src"
	for _, level := range []encryptionLevel{initial, handshake, earlyData, application} {
		packetNumber := creator.nextSendingPacketNumber()
		creator.packet.encryptionLevel, creator.packet.packetNumberLength = level, 2
		headerSize := creator.packetHeaderSize()
		h := creator.fillPacketHeader(level, 2)
		if h.packetNumber != packetNumber || creator.packet.packetNumber != packetNumber || headerSize != h.getPacketHeaderSize() {
			t.Fatalf("expected packet %d with %d header bytes, got %+v", packetNumber, headerSize, h)
		}
		if h.getEncryptionLevel() != level || h.sourceConnectionID != "src" || h.destinationConnectionID != "dest" || h.versionFlag != (level != application) ||
			(h.sourceConnectionIDIncluded == connectionIDPresent) != (level != application) {
			t.Fatalf("%s: %+v", level, h)
		}
		w := newWriter(make([]byte, h.getPacketHeaderSize()))
		if _, ok := q.appendIETFPacketHeader(&h, &w); !ok || w.Length() != h.getPacketHeaderSize() || q.lastWrittenPacketNumberLength != int(h.packetNumberLength) {
			t.Fatalf("header size %d, wrote %d", h.getPacketHeaderSize(), w.Length())
		}
		if level == application && bytes.Contains(w.Data(), []byte("src")) {
			t.Fatal("short header leaked source connection ID")
		}
	}
	for _, version := range []parsedQuicVersion{versionRFCv1, versionRFCv2} {
		for _, typ := range []quicLongHeaderType{initialPacket, zeroRTTProtected, handshakePacket, retryPacket} {
			if getLongHeaderType(flagLongHeader|longHeaderTypeToOnWireValue(typ, version), version) != typ {
				t.Fatalf("long header %d on %d", typ, version)
			}
		}
	}
	for length := 0; length <= 9; length++ {
		w := newWriter(make([]byte, 8))
		want := length == 1 || length == 2 || length == 4 || length == 6 || length == 8
		if appendPacketNumber(uint8(length), 1, &w) != want {
			t.Fatalf("packet number width %d", length)
		}
	}
	n := uint64(noPacketNumber)
	for _, v := range []uint64{noPacketNumber, 0, 7, noPacketNumber, 2, 3} {
		updateMaxPacketNumber(&n, v)
	}
	if n != 7 {
		t.Fatal(n)
	}
}

func TestInvalidLongHeaderLength(t *testing.T) {
	for _, tc := range []struct {
		data []byte
		want string
	}{
		{[]byte{0x40}, "Unable to read long header payload length."},
		{[]byte{1}, "Long header payload length longer than packet."},
	} {
		q := newQuicFramer()
		r := newReader(tc.data)
		h := packetHeader{version: q.version, form: ietfLongHeaderPacket, longPacketType: handshakePacket}
		if q.maybeProcessIETFLength(&r, &h) || q.errorCode != qInvalidPacketHeader || q.detailedError != tc.want {
			t.Errorf("length %x: %v, %q", tc.data, q.errorCode, q.detailedError)
		}
	}
}

func TestPacketHeaderFailures(t *testing.T) {
	s := activeTestSession(t)
	if ok := s.framer.processPacket(unhex(t, "e00000000100004010")); s.err != nil || ok || s.framer.errorCode != qInvalidPacketHeader ||
		s.framer.detailedError != "Long header payload length longer than packet." || s.framer.isProcessingPacket {
		t.Fatalf("bad long header: %v, %v, %q", ok, s.err, s.framer.detailedError)
	}
	s.defaultPath.statelessResetToken = bytes.Repeat([]byte{0xae}, statelessResetTokenLength)
	var h packetHeader
	h.form = ietfLongHeaderPacket
	h.hasPossibleStatelessResetToken = true
	copy(h.possibleStatelessResetToken[:], s.defaultPath.statelessResetToken)
	if s.framer.isIETFStatelessResetPacket(&h) {
		t.Fatal("long header carried a stateless reset")
	}
	h.form = ietfShortHeaderPacket
	h.possibleStatelessResetToken[0] ^= 1
	if s.framer.isIETFStatelessResetPacket(&h) {
		t.Fatal("accepted a different stateless reset token")
	}
	wire := peerPacket(t, s, 0, pingFrame{}.quicFrame(), paddingFrame{numPaddingBytes: 8}.quicFrame())
	s.packetCreator.queuedFrames = []quicFrame{pingFrame{}.quicFrame()}
	processed := s.framer.processPacket(wire)
	if ce, ok := s.err.(*ConnectionError); !ok || processed || ce.internal != qInternalError || s.lastReceivedPacketInfo.decrypted || s.framer.isProcessingPacket {
		t.Fatalf("pending packet was not rejected before decryption: %v", s.err)
	}
	s = activeTestSession(t)
	if processed := s.framer.processPacket(wire); s.err != nil || !processed || s.framer.largestDecryptedPacketNumbers[applicationData] != 0 {
		t.Fatalf("packet 0 was not accepted: %v", s.err)
	}
}

func TestKeyUpdate(t *testing.T) {
	for _, cipher := range []*ssl.Cipher{testAES128, testAES256, testChaCha20} {
		t.Run(fmt.Sprintf("%04x", cipher.ProtocolID()), func(t *testing.T) {
			testKeyUpdate(t, cipher)
		})
	}
}

func testKeyUpdate(t *testing.T, cipher *ssl.Cipher) {
	k := testPeerFramer(nil)
	secret := make([]byte, digest.Size(cipher.HandshakeDigest()))
	k.testConnection().visitor.cryptoStream.getCipher = func() *ssl.Cipher { return cipher }
	k.testConnection().visitor.cryptoStream.tlsHandshaker.setWriteSecret(application, cipher, secret)
	if k.testConnection().err != nil {
		t.Fatal(k.testConnection().err)
	}

	if !k.testConnection().visitor.cryptoStream.setReadSecret(application, cipher, secret) {
		t.Fatal("SetReadSecret failed")
	}
	q := newQuicFramer()
	send := func(k *quicFramer, num uint64) []byte {
		t.Helper()
		h := packetHeader{form: ietfShortHeaderPacket, destinationConnectionIDIncluded: connectionIDPresent, sourceConnectionIDIncluded: connectionIDAbsent, packetNumber: num, packetNumberLength: 2}
		p, ok := q.buildTestPacket(make([]byte, 150), &h, []quicFrame{pingFrame{}.quicFrame(), paddingFrame{numPaddingBytes: 11}.quicFrame()}, k.encrypter[application], k.currentKeyPhaseBit)
		if !ok {
			t.Fatal("serialize")
		}
		return p
	}
	peer := testPeerFramer(k)
	_, p, _ := readPacket(t, k, send(peer, 10))
	if p == nil {
		t.Fatal("phase 0")
	}
	previous := send(peer, 11)
	if !peer.doKeyUpdate() {
		t.Fatal("update")
	}
	next := send(peer, 12)
	bad := bytes.Clone(next)
	bad[len(bad)-1] ^= 1
	_, p, _ = readPacket(t, k, bad)
	if p != nil || k.currentKeyPhaseBit {
		t.Fatal("invalid update")
	}
	if k.nextDecrypter == nil || k.potentialPeerKeyUpdateAttemptCount != 1 || !bytes.Equal(k.testConnection().visitor.cryptoStream.latestWriteSecret, peer.testConnection().visitor.cryptoStream.latestWriteSecret) {
		t.Fatal("missing candidate")
	}
	candidate := k.nextDecrypter
	_, p, _ = readPacket(t, k, bad)
	if p != nil || k.nextDecrypter != candidate || k.potentialPeerKeyUpdateAttemptCount != 2 {
		t.Fatal("rotated twice on invalid packet")
	}
	_, p, _ = readPacket(t, k, next)
	if p == nil || !k.currentKeyPhaseBit || k.currentKeyPhaseFirstReceivedPacketNumber != 12 {
		t.Fatal("phase 1")
	}
	if k.potentialPeerKeyUpdateAttemptCount != 0 || k.decrypter[application] != candidate || !k.testConnection().alarms.deadlines[discardPreviousOneRTTKeysSlot].Equal(time.Unix(0, 0).Add(3*k.testConnection().sentPacketManager.ptoDelay())) {
		t.Fatal("phase transition")
	}
	_, p, _ = readPacket(t, k, previous)
	if p == nil || !k.currentKeyPhaseBit || k.currentKeyPhaseFirstReceivedPacketNumber != 12 {
		t.Fatal("late packet")
	}
	k.previousDecrypter = nil
	_, p, _ = readPacket(t, k, previous)
	if p != nil {
		t.Fatal("expired key")
	}
	_, p, _ = readPacket(t, peer, send(k, 13))
	if p == nil || !peer.currentKeyPhaseBit {
		t.Fatal("phase 1 reply")
	}
	if !k.doKeyUpdate() {
		t.Fatal("update")
	}
	_, p, _ = readPacket(t, peer, send(k, 14))
	if p == nil || peer.currentKeyPhaseBit {
		t.Fatal("phase 2")
	}
}

func (q *quicFramer) buildTestPacket(dst []byte, h *packetHeader, frames []quicFrame, c *quicCrypter, phase bool) ([]byte, bool) {
	if c == nil || len(dst) < authTagSize {
		return nil, false
	}
	peer := *q
	peer.dataProducer = nil
	peer.currentKeyPhaseBit = phase
	level := h.getEncryptionLevel()
	peer.encrypter[level] = c
	n := peer.buildDataPacket(h, frames, dst[:c.maxPlaintextSize(len(dst))], level)
	if n == 0 {
		return nil, false
	}
	return peer.encryptInPlace(level, h.packetNumber, h.getPacketHeaderSize(), n, dst)
}

func TestPublicHeaderVersionLabels(t *testing.T) {
	q := newQuicFramer()
	var rc referenceCases
	for _, label := range []string{
		"6b3343cf", "ff00001d", "51303436", "51303433", "51303438", "54303438",
		"ff00000b", "ff000015", "ff000016", "cabadaba", "50524f58", "1200ef45",
	} {
		for _, first := range []string{"c0", "d2", "e1", "f3"} {
			for _, tail := range []string{
				"", "00", "0000", "000000", "00004000", "000080000001aa", "0000c000000000000000",
				"500102030405060708", "110102030405060708",
			} {
				header := first + label + tail
				input := "H 0 " + header
				r := newReader(unhex(t, header))
				var h packetHeader
				if !q.processIETFPacketHeader(&r, &h) {
					rc.check(input, 0, q.detailedError)
				} else {
					rc.check(input, 1, int(h.longPacketType), r.BytesRemaining(), len(h.destinationConnectionID), len(h.sourceConnectionID), len(h.retryToken), bit(h.spinBit))
				}
			}
		}
	}
	rc.run(t, "4d68ddadfdda0a9886cdbb606620e216e99c4d3fa0424ac0647e58582197e6b4")
}

func TestHeaderProtectionWithNonMinimalLengths(t *testing.T) {
	k := testPeerFramer(nil)
	if err := k.testConnection().installInitialCrypters("abcdefgh"); err != nil {
		t.Fatal(err)
	}
	for _, tokenLen := range []int{1, 2, 4, 8} {
		for _, lengthLen := range []int{1, 2, 4, 8} {
			// Build the peer packet independently of the client's default
			// two-byte long-header length and minimal token length.
			buf := make([]byte, 100)
			w := newWriter(buf)
			w.WriteBytes(unhex(t, "c1000000010000"))
			w.WriteVarInt62WithForcedLength(1, tokenLen)
			w.WriteUInt8(0xaa)
			w.WriteVarInt62WithForcedLength(2+2+authTagSize, lengthLen)
			w.WriteUInt16(9)
			adLen := w.Length()
			w.WriteBytes([]byte{1, 0})
			c := k.decrypter[initial]
			if _, ok := c.encryptPacket(9, buf[:adLen], buf[adLen:w.Length()], buf[adLen:]); !ok {
				t.Fatal("encryption")
			}
			wire := buf[:w.Length()+authTagSize]
			peer := *k
			peer.encrypter[initial] = c
			peer.lastWrittenPacketNumberLength = 2
			if !peer.applyHeaderProtection(initial, wire, adLen) {
				t.Fatal("header protection")
			}
			before := bytes.Clone(wire)
			h, payload, tail := readPacket(t, k, wire)
			if h.packetNumber != 9 || int(h.retryTokenLengthLength) != tokenLen || int(h.lengthLength) != lengthLen || h.getPacketHeaderSize() != adLen ||
				h.remainingPacketLength != 20 || !bytes.Equal(payload, []byte{1, 0}) || tail != nil || !bytes.Equal(wire, before) {
				t.Fatalf("lengths %d,%d: header %+v payload %x tail %x", tokenLen, lengthLen, h, payload, tail)
			}
		}
	}
}

func TestPacketSizeBeforeLargestDecrypted(t *testing.T) {
	s := activeTestSession(t)
	h := packetHeader{form: ietfShortHeaderPacket, destinationConnectionIDIncluded: connectionIDPresent, sourceConnectionIDIncluded: connectionIDAbsent, packetNumber: 90, packetNumberLength: 2}
	p, ok := s.framer.buildTestPacket(make([]byte, maxIncomingPacketSize+40), &h, []quicFrame{paddingFrame{numPaddingBytes: -1}.quicFrame()}, s.framer.decrypter[application], false)
	if !ok {
		t.Fatal("serialize")
	}
	s.processUDPPacket(s.reader, p, s.stats.start)
	if ce, ok := s.err.(*ConnectionError); !ok || ce.internal != qPacketTooLarge || s.framer.largestDecryptedPacketNumbers[applicationData] != noPacketNumber {
		t.Fatal("oversized packet advanced the number space", s.err, s.framer.largestDecryptedPacketNumbers)
	}
}

func TestStatelessResetChecksPayloadOnly(t *testing.T) {
	s := activeTestSession(t)
	s.defaultPath.clientConnectionID = "id"
	s.packetCreator.clientConnectionID = "id"
	s.framer.expectedClientConnectionIDLength = 2
	s.defaultPath.statelessResetToken = append([]byte("d"), make([]byte, 15)...)
	packet := append([]byte{0x40, 'i'}, s.defaultPath.statelessResetToken...)
	s.processUDPPacket(s.reader, packet, s.stats.start)
	if s.err != nil {
		t.Fatal("counted part of the connection ID in the token", s.err)
	}
	packet = append([]byte{0x40, 'i', 'd'}, s.defaultPath.statelessResetToken...)
	s.processUDPPacket(s.reader, packet, s.stats.start)
	if ce, ok := s.err.(*ConnectionError); !ok || !ce.Remote || ce.internal != qPublicReset {
		t.Fatal("missed stateless reset", s.err)
	}
}

func TestAEADLimitChecks(t *testing.T) {
	s := activeTestSession(t)
	k := s.framer
	limit := k.getOneRTTEncrypterConfidentialityLimit()
	if (&quicFramer{}).getOneRTTEncrypterConfidentialityLimit() != 0 {
		t.Fatal("missing encrypter")
	}
	s.lowestPacketSentInCurrentKeyPhase = 1
	packet := serializedPacket{encryptionLevel: application, packetNumber: limit - 1000}
	s.sentPacketManager.unackedPackets.largestAcked = 7
	s.sentPacketManager.unackedPackets.largestAckedPackets[handshakeData] = 7
	s.lastReceivedPacketInfo.decryptedLevel = application
	if s.maybeHandleAEADConfidentialityLimits(&packet) || k.currentKeyPhaseBit {
		t.Fatal("updated with acknowledgement in a different packet number space", s.err)
	}
	s.sentPacketManager.unackedPackets.largestAckedPackets[applicationData] = 1
	packet.encryptionLevel = handshake
	if s.maybeHandleAEADConfidentialityLimits(&packet) || k.currentKeyPhaseBit {
		t.Fatal("updated on handshake packet", s.err)
	}
	packet.encryptionLevel = application
	if s.maybeHandleAEADConfidentialityLimits(&packet) || !k.currentKeyPhaseBit || s.lowestPacketSentInCurrentKeyPhase != noPacketNumber || s.GetStats().keyUpdateCount != 1 {
		t.Fatal("failed to rotate", s.err)
	}
	s.lowestPacketSentInCurrentKeyPhase = limit
	packet.packetNumber = limit - 1
	closed := s.maybeHandleAEADConfidentialityLimits(&packet)
	if ce, ok := s.err.(*ConnectionError); !closed || !ok || ce.internal != qInternalError {
		t.Fatal("packet number regression", s.err)
	}

	s = activeTestSession(t)
	s.lowestPacketSentInCurrentKeyPhase = limit
	packet.packetNumber = 2*limit - 1
	closed = s.maybeHandleAEADConfidentialityLimits(&packet)
	if ce, ok := s.err.(*ConnectionError); !closed || !ok || ce.internal != qAEADLimitReached {
		t.Fatal("confidentiality limit", s.err)
	}

	s = activeTestSession(t)
	s.stats.numFailedAuthenticationPacketsReceived = s.framer.decrypter[application].integrityLimit() - 1
	s.onUndecryptablePacket(nil, application, true)
	if ce, ok := s.err.(*ConnectionError); !ok || ce.internal != qAEADLimitReached {
		t.Fatal("integrity limit", s.err)
	}
}
