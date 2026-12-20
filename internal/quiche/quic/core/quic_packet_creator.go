// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_packet_creator.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

func encryptionLevelToLongHeaderType(level encryptionLevel) quicLongHeaderType {
	switch level {
	case initial:
		return initialPacket
	case handshake:
		return handshakePacket
	case earlyData:
		return zeroRTTProtected
	case application:
		return invalidPacketType
	default:
		return invalidPacketType
	}
}

// QUICHE uses a single, monotonically increasing sending packet number.
// Acknowledgement, loss and decryption have three separate spaces.
type packetCreator struct {
	framer              *quicFramer
	random              *quicheRandom
	maxPacketLength     uint64
	nextMaxPacketLength uint64
	maxPlaintextSize    int
	serverID, clientID  connectionID

	// The sequence fields of packet_ survive a move of the current packet.
	packetNumber         uint64
	packetNumberLength   uint8
	packet               packetBuilder
	token                []byte
	flusherAttached      bool
	maxDatagramFrameSize uint64
}

// The stream scheduler suspends ConsumeData between individual UDP writes.
// As in QuicPacketCreator, size counts plaintext bytes and limit is the
// maximum ciphertext size. Only a successful write sets encryptedBuffer.
type packetBuilder struct {
	framer                  *quicFramer
	random                  *quicheRandom
	limit, maxPlaintextSize int
	frames                  []quicFrame
	size                    int
	serializedPacket
	pendingPaddingBytes        uint64
	needsFullPadding           bool
	nextTransmissionType       transmissionType
	latchedHardMaxPacketLength uint64

	header   packetHeader
	fastPath bool
	err      error

	// Only the live packet can flush itself through the connection. Copies
	// used for serialization (including a rebuilt Initial) have no delegate.
	delegate *quicConnection
	now      time.Time
}

func newPacketCreator(random *quicheRandom, framer *quicFramer, server connectionID) packetCreator {
	p := packetCreator{random: random, framer: framer, packetNumber: noPacketNumber, packetNumberLength: 1, serverID: server}
	p.setMaxPacketLength(defaultMaxPacketSize)
	return p
}

func (p *packetCreator) setEncrypter(level encryptionLevel, encrypter *packetCrypter) {
	p.framer.setEncrypter(level, encrypter)
	p.maxPlaintextSize = p.framer.getMaxPlaintextSize(int(p.maxPacketLength))
}

func (p *packetCreator) startPacket(level encryptionLevel, n uint8, limit int) packetBuilder {
	h := p.fillPacketHeader(level, n)
	packet := newSerializedPacket(noPacketNumber, n, nil, false)
	packet.encryptionLevel = level
	maxPlaintextSize := p.maxPlaintextSize
	if limit != int(p.maxPacketLength) {
		maxPlaintextSize = p.framer.getMaxPlaintextSize(limit)
	}
	return packetBuilder{serializedPacket: packet, header: h, framer: p.framer, random: p.random, limit: limit, maxPlaintextSize: maxPlaintextSize}
}

func (p *packetCreator) hasPendingStreamFramesOfStream(id uint32) bool {
	for _, frame := range p.packet.retransmittableFrames {
		if frame.typ == fStream && frame.id == id {
			return true
		}
	}
	return false
}

func (p *packetBuilder) canSetMaxPacketLength() bool {
	return len(p.frames) == 0
}

func (p *packetCreator) setMaxPacketLength(length uint64) {
	if !p.packet.canSetMaxPacketLength() {
		p.nextMaxPacketLength = length
		return
	}
	// QUICHE stores a single active limit. The Go builder caches it
	// across writes, even before the first frame has been queued.
	b := &p.packet
	current := p.maxPacketLength
	if b.framer != nil {
		current = uint64(b.limit)
	}
	if length == current {
		return
	}
	plain := p.framer.getMaxPlaintextSize(int(length))
	if b.framer != nil {
		b.limit, b.maxPlaintextSize = int(length), plain
		// OnSerializedPacket removes a soft limit before calling its
		// delegate. Keep the latched hard limit on the creator.
		if b.latchedHardMaxPacketLength != 0 {
			return
		}
	}
	p.maxPacketLength, p.maxPlaintextSize = length, plain
}

func (p *packetCreator) setMaxDatagramFrameSize(size uint64) {
	// QuicPacketLength is uint16 on every supported target.
	const upperBound = 1<<16 - 1
	if size > upperBound {
		size = upperBound
	}
	p.maxDatagramFrameSize = size
}

func (p *packetBuilder) setSoftMaxPacketLength(length int) bool {
	if length > p.limit {
		return false
	}
	if p.framer.getMaxPlaintextSize(length) < p.header.getPacketHeaderSize()+minPlaintextPacketSize(p.header.packetNumberLength) {
		p.removeSoftMaxPacketLength()
		return false
	}
	p.latchedHardMaxPacketLength = uint64(p.limit)
	p.limit = length
	p.maxPlaintextSize = p.framer.getMaxPlaintextSize(length)
	return true
}

// The flusher already moved the current packet into the argument,
// leaving the creator's queue empty before the delegate runs.
func (p *packetCreator) onSerializedPacket(delegate *quicConnection, packet *packetBuilder, now time.Time) error {
	if packet.transmissionType == notRetransmission {
		packet.bytesNotRetransmitted = 0
	}
	err := delegate.onSerializedPacket(packet, now)
	if p.nextMaxPacketLength != 0 {
		p.setMaxPacketLength(p.nextMaxPacketLength)
		p.nextMaxPacketLength = 0
	}
	return err
}

// QuicPacketCreator::FlushCurrentPacket transfers the pending packet to
// OnSerializedPacket. The next packet starts without the old soft limit.
func (p *packetBuilder) flushCurrentPacket(conn *quicConnection, now time.Time) error {
	if p.err != nil {
		return p.err
	}
	if len(p.frames) == 0 && p.pendingPaddingBytes == 0 {
		*p = packetBuilder{}
		return nil
	}
	packet := *p
	packet.delegate = nil
	*p = packetBuilder{}
	return conn.serializePacket(packet, now)
}

func (p *packetCreator) hasPendingFrames() bool {
	return len(p.packet.frames) != 0
}

func (p *packetCreator) updatePacketNumberLength(leastPacketAwaitedByPeer, maxPacketsInFlight uint64) {
	if p.hasPendingFrames() {
		return
	}
	nextPacketNumber := p.nextSendingPacketNumber()
	currentDelta := nextPacketNumber - leastPacketAwaitedByPeer
	delta := maxBytes(currentDelta, maxPacketsInFlight)
	packetNumberLength := getMinPacketNumberLength(delta * 4)
	if p.packetNumberLength == packetNumberLength {
		return
	}
	p.packetNumberLength = packetNumberLength
}

func (p *packetCreator) skipNPacketNumbers(count, leastPacketAwaitedByPeer, maxPacketsInFlight uint64) {
	if p.hasPendingFrames() {
		return
	}
	if p.packetNumber > p.packetNumber+count {
		return
	}
	p.packetNumber += count
	p.updatePacketNumberLength(leastPacketAwaitedByPeer, maxPacketsInFlight)
}

func (p *packetBuilder) consumeCryptoDataToFillCurrentPacket(writeLength, offset uint64, typ transmissionType) uint64 {
	frame, ok := p.createCryptoFrame(writeLength, offset)
	if !ok {
		return 0
	}
	p.needsFullPadding = true
	if !p.addFrame(frame, typ) {
		return 0
	}
	return uint64(frame.dataLength)
}

func (p *packetBuilder) consumeDataToFillCurrentPacket(id uint32, dataSize, offset uint64, fin bool, typ transmissionType) (uint64, bool) {
	if !p.hasRoomForStreamFrame(id, offset, dataSize) {
		return 0, false
	}
	frame := p.createStreamFrame(id, dataSize, offset, fin)
	if !p.addFrame(frame, typ) {
		return 0, false
	}
	return uint64(frame.dataLength), frame.fin
}

func (p *packetBuilder) hasRoomForStreamFrame(id uint32, offset, dataSize uint64) bool {
	minimum := getMinStreamFrameSize(id, offset, true, int(dataSize))
	if p.bytesFree() > minimum {
		return true
	}
	if !p.removeSoftMaxPacketLength() {
		return false
	}
	return p.bytesFree() > minimum
}

func (p *packetBuilder) createStreamFrame(id uint32, dataSize, offset uint64, fin bool) quicFrame {
	minFrameSize := getMinStreamFrameSize(id, offset, true, int(dataSize))
	bytesConsumed := minBytes(uint64(p.bytesFree()-minFrameSize), dataSize)
	setFin := fin && bytesConsumed == dataSize
	return quicFrame{typ: fStream, id: id, offset: offset, dataLength: uint16(bytesConsumed), fin: setFin}
}

func (p *packetBuilder) createCryptoFrame(writeLength, offset uint64) (quicFrame, bool) {
	minFrameSize := getMinCryptoFrameSize(offset, int(writeLength))
	if p.bytesFree() <= minFrameSize && (!p.removeSoftMaxPacketLength() || p.bytesFree() <= minFrameSize) {
		return quicFrame{}, false
	}
	maxWriteLength := p.bytesFree() - minFrameSize
	bytesConsumed := minBytes(uint64(maxWriteLength), writeLength)
	return quicFrame{typ: fCrypto, level: p.encryptionLevel, offset: offset, dataLength: uint16(bytesConsumed)}, true
}

func (p *packetBuilder) reserializeInitialPacketInCoalescedPacket(dst []byte, paddingSize int) ([]byte, bool) {
	packet := newSerializedPacket(p.packetNumber, p.packetNumberLength, nil, false)
	rebuilt := packetBuilder{serializedPacket: packet, header: p.header, framer: p.framer, random: p.random, limit: len(dst), maxPlaintextSize: p.framer.getMaxPlaintextSize(len(dst))}
	for _, frame := range p.nonretransmittableFrames {
		if !rebuilt.addFrame(frame, p.transmissionType) {
			return nil, false
		}
	}
	for _, frame := range p.frames {
		if !rebuilt.addFrame(frame, p.transmissionType) {
			return nil, false
		}
	}
	if paddingSize > 0 && !rebuilt.addFrame(quicFrame{typ: fPadding, value: uint64(paddingSize)}, p.transmissionType) {
		return nil, false
	}
	if !rebuilt.serializePacket(dst, false) {
		return nil, false
	}
	return rebuilt.encryptedBuffer, true
}

// The short tail of a fast-path write also uses the direct writer. Padding
// precedes STREAM, so its length field can be omitted.
func (p *packetBuilder) createAndSerializeStreamFrame(dst []byte) bool {
	level := p.encryptionLevel
	frame := p.frames[len(p.frames)-1]
	w := newWriter(dst)
	lengthOffset, ok := p.framer.appendIETFPacketHeader(&p.header, &w)
	if !ok {
		return false
	}
	// ConsumeDataFastPath has already reserved the stream range while the
	// Go writer waited for the output datagram buffer.
	minFrameSize := getMinStreamFrameSize(frame.id, frame.offset, true, int(frame.dataLength))
	plaintextBytesWritten := minFrameSize + int(frame.dataLength)
	minimum := minPlaintextPacketSize(p.packetNumberLength)
	needsPadding := plaintextBytesWritten < minimum
	if needsPadding {
		if !w.WritePaddingBytes(minimum - plaintextBytesWritten) {
			return false
		}
		needsPadding = false
	}
	omitFrameLength := !needsPadding
	if !p.framer.appendIETFFrameType(&w, frame, omitFrameLength) {
		return false
	}
	if !p.framer.appendIETFStreamFrame(&w, frame, omitFrameLength) {
		return false
	}
	if !p.framer.writeIETFLongHeaderLength(&p.header, &w, lengthOffset, level) {
		return false
	}
	p.transmissionType = p.nextTransmissionType
	encrypted, ok := p.framer.encryptInPlace(level, p.packetNumber, p.header.getPacketHeaderSize(), w.Length(), dst)
	if !ok {
		return false
	}
	p.size = 0
	p.encryptedBuffer = encrypted
	p.retransmittableFrames = append(p.retransmittableFrames, frame.record())
	return true
}

func (p *packetBuilder) expansionOnNewFrame() int {
	if len(p.frames) == 0 {
		return 0
	}
	return expansionOnNewFrameWithLastFrame(p.frames[len(p.frames)-1])
}

func expansionOnNewFrameWithLastFrame(last quicFrame) int {
	if last.typ == fExtensionDatagramV99 || last.typ == fExtensionDatagramNoLengthV99 {
		return common.GetVarInt62Len(uint64(len(last.data)))
	}
	if last.typ != fStream {
		return 0
	}
	return common.GetVarInt62Len(uint64(last.dataLength))
}

func (p *packetBuilder) bytesFree() int {
	consumed := p.packetSize() + p.expansionOnNewFrame()
	if consumed > p.maxPlaintextSize {
		consumed = p.maxPlaintextSize
	}
	return p.maxPlaintextSize - consumed
}

func (p *packetBuilder) bytesFreeForPadding() int {
	consumed := p.packetSize()
	if consumed > p.maxPlaintextSize {
		consumed = p.maxPlaintextSize
	}
	return p.maxPlaintextSize - consumed
}

func (p *packetBuilder) packetSize() int {
	if len(p.frames) == 0 {
		return p.header.getPacketHeaderSize()
	}
	return p.size
}

func (p *packetBuilder) addPaddedSavedFrame(frame quicFrame, typ transmissionType) bool {
	if p.addFrame(frame, typ) {
		p.needsFullPadding = true
		return true
	}
	return false
}

func (p *packetBuilder) maybeBuildDataPacketWithChaosProtection(dst []byte) int {
	if p.encryptionLevel != initial || p.framer.dataProducer == nil || p.random == nil {
		return 0
	}
	c := newChaosProtector(len(dst), p.encryptionLevel, p.framer, p.random)
	return c.buildDataPacket(&p.header, p.frames, dst)
}

func (p *packetBuilder) serializePacket(dst []byte, allowPadding bool) bool {
	if p.encryptedBuffer != nil {
		p.err = newConnectionCloseFrame(qFailedToSerializePacket, 0, "Packet's encrypted buffer is not empty before serialization", 0)
		return false
	}
	if p.err != nil {
		return false
	}
	if p.fastPath {
		return p.createAndSerializeStreamFrame(dst)
	}
	if allowPadding {
		p.maybeAddPadding()
	}
	level := p.encryptionLevel
	if p.framer.encrypter[level] == nil {
		return false
	}
	if p.size == 0 || p.size > len(dst) {
		return false
	}
	plaintext := dst[:p.size]
	length := p.maybeBuildDataPacketWithChaosProtection(plaintext)
	if length == 0 {
		length = p.framer.buildDataPacket(&p.header, p.frames, plaintext, level)
	}
	if length == 0 {
		return false
	}
	possiblyTruncated := p.size == p.maxPlaintextSize && len(p.frames) == 1 && isIETFAckFrame(p.frames[0].typ)
	if !possiblyTruncated && length != p.size {
		return false
	}
	encrypted, ok := p.framer.encryptInPlace(level, p.packetNumber, p.header.getPacketHeaderSize(), length, dst)
	if !ok {
		return false
	}
	p.size = 0
	p.encryptedBuffer = encrypted
	return true
}

func (p *packetCreator) serializePathChallengeConnectivityProbingPacket(dst []byte, payload []byte) (serializedPacket, bool) {
	p.packet.removeSoftMaxPacketLength()
	// This client probes only after application keys are installed.
	h := p.fillPacketHeader(application, p.packetNumberLength)
	p.assignPacketNumber(&h)
	if p.framer.encrypter[application] == nil {
		return serializedPacket{}, false
	}
	length := p.buildPaddedPathChallengePacket(&h, dst[:p.framer.getMaxPlaintextSize(len(dst))], payload)
	if length == 0 {
		return serializedPacket{}, false
	}
	encrypted, ok := p.framer.encryptInPlace(application, h.packetNumber, h.getPacketHeaderSize(), length, dst)
	if !ok {
		return serializedPacket{}, false
	}
	packet := newSerializedPacket(h.packetNumber, h.packetNumberLength, encrypted, false)
	packet.encryptionLevel = application
	packet.transmissionType = notRetransmission
	return packet, true
}

func (p *packetCreator) buildPaddedPathChallengePacket(h *packetHeader, dst []byte, payload []byte) int {
	frames := []quicFrame{{typ: fPathChallenge, data: payload}, {typ: fPadding, value: ^uint64(0)}}
	return p.framer.buildDataPacket(h, frames, dst, application)
}

func (p *packetCreator) serializeCoalescedPacket(c *coalescedPacket, dst []byte) ([]byte, error) {
	if p.hasPendingFrames() || int(c.limit) > len(dst) {
		return nil, newConnectionCloseFrame(qFailedToSerializePacket, 0, "Failed to serialize coalesced packet.", 0)
	}
	p.packet.removeSoftMaxPacketLength()
	dst = dst[:c.limit]
	packetLength := 0
	if c.containsPacketOfEncryptionLevel(initial) {
		paddingSize := int(c.limit - c.length)
		packet, ok := c.initialPacket.reserializeInitialPacketInCoalescedPacket(dst, paddingSize)
		if !ok {
			return nil, newConnectionCloseFrame(qFailedToSerializePacket, 0, "Failed to serialize coalesced packet.", 0)
		}
		packetLength += len(packet)
	}
	n, ok := c.copyEncryptedBuffers(dst[packetLength:])
	if !ok {
		return nil, newConnectionCloseFrame(qFailedToSerializePacket, 0, "Failed to serialize coalesced packet.", 0)
	}
	packetLength += n
	return dst[:packetLength], nil
}

func (p *packetCreator) getSourceConnectionIDIncluded(level encryptionLevel) connectionIDIncluded {
	if hasIETFLongHeader(level) {
		return connectionIDPresent
	}
	return connectionIDAbsent
}

func (p *packetCreator) getRetryTokenLengthLength(level encryptionLevel) uint8 {
	if hasIETFLongHeader(level) && encryptionLevelToLongHeaderType(level) == initialPacket {
		return uint8(common.GetVarInt62Len(uint64(len(p.getRetryToken(level)))))
	}
	return 0
}

func (p *packetCreator) getRetryToken(level encryptionLevel) []byte {
	if hasIETFLongHeader(level) && encryptionLevelToLongHeaderType(level) == initialPacket {
		return p.token
	}
	return nil
}

func (p *packetCreator) setRetryToken(token []byte) {
	p.token = bytes.Clone(token)
}

func (p *packetBuilder) consumeRetransmittableControlFrame(frame quicFrame) bool {
	// The outer packet acquisition invokes MaybeBundleOpportunistically.
	// A nested reset can already hold the HTTP/3 session lock.
	if len(p.frames) != 0 && p.addFrame(frame, p.nextTransmissionType) {
		return true
	}
	if frame.typ != fPing && frame.typ != fConnectionClose && frame.typ != fApplicationClose &&
		p.delegate != nil && !p.delegate.shouldGeneratePacket(hasRetransmittableData, p.now) {
		return false
	}
	return p.addFrame(frame, p.nextTransmissionType)
}

func (p *packetBuilder) maybeBundleOpportunistically() {
	if p.delegate == nil || p.delegate.sendingConnectionClose {
		return
	}
	// A nested write may set a different transmission type.
	typ := p.nextTransmissionType
	p.delegate.maybeBundleOpportunistically(p, typ, p.now)
	p.nextTransmissionType = typ
}

// The connection grants one datagram at a time. When ConsumeData resumes,
// keep the fast path until the final short write from this request.
func (p *packetBuilder) consumeData(id uint32, writeLength, offset uint64, fin bool, fast *bool) (uint64, bool) {
	if p.nextTransmissionType == notRetransmission {
		if sendWindow := p.framer.dataProducer.getFlowControlSendWindowSize(id); writeLength > sendWindow {
			writeLength = sendWindow
			fin = false
		}
	}
	if !p.hasRoomForStreamFrame(id, offset, writeLength) {
		return 0, false
	}
	if !fin && writeLength == 0 {
		return 0, false
	}
	if len(p.frames) != 0 || p.hasSoftMaxPacketLength() {
		*fast = false
	} else if writeLength > maxOutgoingPacketSize {
		*fast = true
	}
	if *fast {
		return p.consumeDataFastPath(id, writeLength, offset, fin)
	}
	if p.delegate != nil && !p.delegate.shouldGeneratePacket(hasRetransmittableData, p.now) {
		return 0, false
	}
	return p.consumeDataToFillCurrentPacket(id, writeLength, offset, fin, p.nextTransmissionType)
}

func (p *packetBuilder) consumeDataFastPath(id uint32, writeLength, offset uint64, fin bool) (uint64, bool) {
	if p.attemptingToSendUnencryptedStreamData() {
		return 0, false
	}
	if p.delegate != nil && !p.delegate.shouldGeneratePacket(hasRetransmittableData, p.now) {
		return 0, false
	}
	frame := p.createStreamFrame(id, writeLength, offset, fin)
	if frame.dataLength == 0 {
		return 0, false
	}
	p.fastPath = true
	p.frames = append(p.frames, frame)
	p.size = p.header.getPacketHeaderSize() + getMinStreamFrameSize(id, offset, true, int(writeLength)) + int(frame.dataLength)
	return uint64(frame.dataLength), frame.fin
}

func (p *packetBuilder) generateRemainingCryptoFrames(writeLength, offset, totalBytesConsumed uint64) uint64 {
	// Yield at FlushCurrentPacket. The substream retains the cursor until
	// the writer permits the next packet of this encryption level.
	if totalBytesConsumed < writeLength && (p.delegate == nil || p.delegate.shouldGeneratePacket(hasRetransmittableData, p.now)) {
		n := p.consumeCryptoDataToFillCurrentPacket(writeLength-totalBytesConsumed, offset+totalBytesConsumed, p.nextTransmissionType)
		if n == 0 {
			return 0
		}
		totalBytesConsumed += n
	}
	return totalBytesConsumed
}

func (p *packetBuilder) multiPacketChaosProtect(writeLength int, offset uint64) (interval, bool) {
	if p.encryptionLevel != initial || p.framer.dataProducer == nil || p.random == nil || offset != 0 || writeLength == 0 ||
		p.delegate != nil && !p.delegate.shouldGeneratePacket(hasRetransmittableData, p.now) {
		return interval{}, false
	}
	minCryptoFrameSize := getMinCryptoFrameSize(offset+uint64(writeLength)-1, writeLength)
	if p.bytesFree() < 2*minCryptoFrameSize {
		return interval{}, false
	}
	maxCryptoDataLengthFirstPacket := p.bytesFree() - 2*minCryptoFrameSize
	maxPlaintextSize := p.maxPlaintextSize
	if maxPlaintextSize < p.header.getPacketHeaderSize()+minCryptoFrameSize {
		return interval{}, false
	}
	maxCryptoDataLengthOtherPackets := maxPlaintextSize - p.header.getPacketHeaderSize() - minCryptoFrameSize
	if writeLength <= maxCryptoDataLengthFirstPacket {
		return interval{}, false
	}
	if maxCryptoDataLengthOtherPackets < maxCryptoDataLengthFirstPacket || maxCryptoDataLengthOtherPackets == 0 {
		return interval{}, false
	}
	firstPacketOccupiedSpace := maxCryptoDataLengthOtherPackets - maxCryptoDataLengthFirstPacket
	numPackets := (writeLength + firstPacketOccupiedSpace + maxCryptoDataLengthOtherPackets - 1) / maxCryptoDataLengthOtherPackets
	dataInOtherPackets := (writeLength + firstPacketOccupiedSpace + numPackets - 1) / numPackets
	if dataInOtherPackets < firstPacketOccupiedSpace {
		return interval{}, false
	}
	dataInFirstPacket := dataInOtherPackets - firstPacketOccupiedSpace
	const minFirstFrameLength, firstFrameLengthRandom = 55, 32
	firstFrameLength := minFirstFrameLength + int(p.random.insecureRandUint64()%firstFrameLengthRandom)
	if writeLength <= firstFrameLength {
		return interval{}, false
	}
	if dataInFirstPacket <= firstFrameLength {
		return interval{}, false
	}
	lastFrameLength := dataInFirstPacket - firstFrameLength
	firstFrame, ok := p.createCryptoFrame(uint64(firstFrameLength), offset)
	if !ok {
		return interval{}, false
	}
	totalBytesConsumed := uint64(firstFrameLength)
	lastOffset := offset + uint64(writeLength-lastFrameLength)
	lastFrame, ok := p.createCryptoFrame(uint64(lastFrameLength), lastOffset)
	if !ok {
		return interval{}, false
	}
	if !p.addFrame(firstFrame, p.nextTransmissionType) {
		return interval{}, false
	}
	if !p.addFrame(lastFrame, p.nextTransmissionType) {
		return interval{}, false
	}
	p.needsFullPadding = true
	// FlushCurrentPacket yields to the writer. GenerateRemainingCryptoFrames
	// resumes at the unsent middle of the original range.
	return interval{offset + totalBytesConsumed, lastOffset}, true
}

// At a packet boundary totalBytesConsumed can include a frame from the end
// of the input. Report that length separately for retransmission accounting.
func (p *packetBuilder) consumeCryptoData(flusher *scopedPacketFlusher, substream *cryptoSubstream, writeLength, offset uint64) (totalBytesConsumed, tailLength uint64) {
	level, typ := p.encryptionLevel, p.nextTransmissionType
	p.maybeBundleOpportunistically()
	if p.err != nil || p.framer == nil {
		return 0, 0
	}
	if p.hasPendingRetransmittableFrames() && level != initial {
		if flusher == nil || !flusher.flushCurrentPacket() {
			return 0, 0
		}
		p = flusher.packetAtLevel(level)
		if p == nil {
			return 0, 0
		}
		p.setTransmissionType(typ)
	}

	if typ == notRetransmission && !substream.middle.empty() {
		start := substream.middle.lo
		if consumed := p.generateRemainingCryptoFrames(substream.middle.hi, 0, start); consumed > start {
			substream.middle.lo = consumed
			totalBytesConsumed = consumed - start
		}
	} else if middle, ok := p.multiPacketChaosProtect(int(writeLength), offset); ok {
		// For a retransmission the pending interval set retains the middle.
		// Only a new ClientHello needs a separate continuation cursor.
		if typ == notRetransmission {
			substream.middle = middle
		}
		tailLength = offset + writeLength - middle.hi
		totalBytesConsumed = writeLength - middle.length()
	} else {
		totalBytesConsumed = p.generateRemainingCryptoFrames(writeLength, offset, 0)
	}
	// A standalone builder transfers its packet to the caller. A live
	// creator flushes at each split and after non-Initial CRYPTO data.
	if flusher != nil && (level != initial || totalBytesConsumed < writeLength) {
		flusher.flushCurrentPacket()
	}
	return totalBytesConsumed, tailLength
}

func (p *packetBuilder) flushAckFrame(frame quicFrame) bool {
	if frame.ack == nil || frame.ack.packets.empty() {
		return false
	}
	if len(p.frames) != 0 && p.addFrame(frame, p.nextTransmissionType) {
		return true
	}
	if p.delegate != nil && !p.delegate.shouldGeneratePacket(noRetransmittableData, p.now) {
		return false
	}
	return p.addFrame(frame, p.nextTransmissionType)
}

func (p *packetBuilder) setTransmissionType(typ transmissionType) {
	p.nextTransmissionType = typ
}

func getLengthLength(level encryptionLevel) uint8 {
	if hasIETFLongHeader(level) {
		typ := encryptionLevelToLongHeaderType(level)
		if typ == initialPacket || typ == zeroRTTProtected || typ == handshakePacket {
			return defaultLongHeaderLengthLength
		}
	}
	return 0
}

func (p *packetCreator) fillPacketHeader(level encryptionLevel, n uint8) packetHeader {
	h := newPacketHeader()
	h.destinationConnectionID = p.serverID
	h.destinationConnectionIDIncluded = connectionIDPresent
	h.sourceConnectionID = p.clientID
	h.sourceConnectionIDIncluded = p.getSourceConnectionIDIncluded(level)
	h.versionFlag = includeVersionInHeader(level)
	// Sizing a packet only needs the number's width. A path probe can
	// advance the counter while frames are queued, so the number itself
	// is assigned by the serializer.
	h.packetNumberLength = n
	h.retryTokenLengthLength = p.getRetryTokenLengthLength(level)
	h.retryToken = p.getRetryToken(level)
	h.lengthLength = getLengthLength(level)
	// Spin is disabled by default in this client. Keep form and version for
	// the common packet-header reader and writer.
	if !h.versionFlag {
		h.form = ietfShortHeaderPacket
		return h
	}
	h.form = ietfLongHeaderPacket
	h.version = supportedQuicVersionForProxying
	h.longPacketType = encryptionLevelToLongHeaderType(level)
	return h
}

func (p *packetBuilder) getSerializedFrameLength(frame quicFrame) int {
	length := p.framer.getSerializedFrameLength(frame, p.bytesFree(), len(p.frames) == 0, true)
	if length == 0 {
		return 0
	}
	frameBytes := p.packetSize() - p.header.getPacketHeaderSize() + p.expansionOnNewFrame() + length
	minimum := minPlaintextPacketSize(p.header.packetNumberLength)
	if frameBytes >= minimum {
		return length
	}
	if p.bytesFree() < length {
		return 0
	}
	free := p.bytesFree() - length
	extra := 1 + expansionOnNewFrameWithLastFrame(frame)
	if extra < minimum-frameBytes {
		extra = minimum - frameBytes
	}
	if free < extra {
		return 0
	}
	return length
}

// FlushCurrentPacket clears the queued frames but keeps the creator's
// encryption level and transmission type for a retry of the same frame.
func (p *packetBuilder) flushForRetry() {
	if p.delegate == nil || len(p.frames) == 0 {
		return
	}
	conn, now := p.delegate, p.now
	level, typ := p.encryptionLevel, p.nextTransmissionType
	if err := p.flushCurrentPacket(conn, now); err != nil {
		p.err = err
		return
	}
	*p, _ = conn.startPacket(level, conn.maxPacketLength())
	p.delegate, p.now, p.nextTransmissionType = conn, now, typ
}

func (p *packetBuilder) addFrame(frame quicFrame, typ transmissionType) bool {
	if p.err != nil || p.framer == nil {
		return false
	}
	// CreateAndSerializeStreamFrame already owns the whole packet.
	if p.fastPath {
		p.flushForRetry()
		return false
	}
	if frame.typ == fStream {
		if p.attemptingToSendUnencryptedStreamData() {
			return false
		}
		if p.maybeCoalesceStreamFrame(frame) {
			return true
		}
	}
	frameLen := p.getSerializedFrameLength(frame)
	if frameLen == 0 && p.removeSoftMaxPacketLength() {
		frameLen = p.getSerializedFrameLength(frame)
	}
	if frameLen == 0 {
		p.flushForRetry()
		return false
	}
	if len(p.frames) == 0 {
		p.size = p.header.getPacketHeaderSize()
	}
	p.size += p.expansionOnNewFrame() + frameLen
	if isRetransmittableFrame(frame.typ) {
		p.retransmittableFrames = append(p.retransmittableFrames, frame.record())
		p.frames = append(p.frames, frame)
		if isHandshakeFrame(frame) {
			p.hasCryptoHandshake = true
		}
	} else {
		if p.encryptionLevel == initial {
			saved := frame
			if frame.typ == fPadding && frame.value == ^uint64(0) {
				saved.value = uint64(frameLen)
			}
			p.nonretransmittableFrames = append(p.nonretransmittableFrames, saved)
		}
		p.frames = append(p.frames, frame)
	}
	if isIETFAckFrame(frame.typ) {
		p.hasAck = true
		p.largestAcked = largestAcked(frame.ack)
		if frame.ack.ecnCounters != nil {
			p.hasAckECN = true
		}
	} else if frame.typ == fAckFrequency {
		p.hasAckFrequency = true
	} else if frame.typ == fExtensionDatagramV99 || frame.typ == fExtensionDatagramNoLengthV99 {
		p.hasDatagram = true
	}
	if typ == notRetransmission {
		p.bytesNotRetransmitted += uint64(frameLen)
	} else if isRetransmittableFrame(frame.typ) {
		p.transmissionType = typ
	}
	return true
}

func (p *packetBuilder) maybeAddExtraPaddingForHeaderProtection() {
	if p.needsFullPadding {
		return
	}
	frameBytes := p.packetSize() - p.header.getPacketHeaderSize()
	minimum := minPlaintextPacketSize(p.packetNumberLength)
	if frameBytes >= minimum {
		return
	}
	minHeaderProtectionPadding := uint64(minimum - frameBytes)
	if p.pendingPaddingBytes < minHeaderProtectionPadding {
		p.pendingPaddingBytes = minHeaderProtectionPadding
	}
}

// HasRoomForStreamFrame and CreateStreamFrame have already reserved a
// STREAM header. Merging does not add that reservation to this write.
func (p *packetBuilder) maybeCoalesceStreamFrame(frame quicFrame) bool {
	if len(p.frames) == 0 || p.frames[len(p.frames)-1].typ != fStream {
		return false
	}
	candidate := &p.frames[len(p.frames)-1]
	if candidate.id != frame.id || candidate.offset+uint64(candidate.dataLength) != frame.offset || int(frame.dataLength) > p.bytesFree() {
		return false
	}
	candidate.dataLength += frame.dataLength
	candidate.fin = frame.fin
	retransmittable := &p.retransmittableFrames[len(p.retransmittableFrames)-1]
	retransmittable.length = uint64(candidate.dataLength)
	retransmittable.fin = candidate.fin
	p.size += int(frame.dataLength)
	return true
}

func (p *packetBuilder) removeSoftMaxPacketLength() bool {
	if p.latchedHardMaxPacketLength == 0 {
		return false
	}
	if !p.canSetMaxPacketLength() {
		return false
	}
	p.limit = int(p.latchedHardMaxPacketLength)
	p.maxPlaintextSize = p.framer.getMaxPlaintextSize(p.limit)
	p.latchedHardMaxPacketLength = 0

	return true
}

func (p *packetBuilder) hasPendingRetransmittableFrames() bool {
	return len(p.retransmittableFrames) != 0
}

func (p *packetBuilder) maybeAddPadding() {
	if p.bytesFreeForPadding() == 0 {
		return
	}
	if p.fate == coalescePacket {
		p.needsFullPadding = false
	}
	p.maybeAddExtraPaddingForHeaderProtection()
	if !p.needsFullPadding && p.pendingPaddingBytes == 0 {
		return
	}
	paddingBytes := -1
	if !p.needsFullPadding {
		paddingBytes = int(minBytes(p.pendingPaddingBytes, uint64(p.bytesFreeForPadding())))
		p.pendingPaddingBytes -= uint64(paddingBytes)
	}
	if len(p.frames) != 0 {
		if p.needsFullPadding {
			paddingBytes = p.bytesFreeForPadding()
		}
		frame := quicFrame{typ: fPadding, value: uint64(paddingBytes)}
		p.frames = append(p.frames, quicFrame{})
		copy(p.frames[1:], p.frames[:len(p.frames)-1])
		p.frames[0] = frame
		p.size += paddingBytes
		if p.encryptionLevel == initial {
			p.nonretransmittableFrames = append(p.nonretransmittableFrames, frame)
		}
		if p.transmissionType == notRetransmission {
			p.bytesNotRetransmitted += uint64(paddingBytes)
		}
	} else {
		p.addFrame(quicFrame{typ: fPadding, value: uint64(paddingBytes)}, p.transmissionType)
	}
}

func includeVersionInHeader(level encryptionLevel) bool { return level < application }
func (p *packetCreator) setServerConnectionID(serverConnectionID connectionID) {
	p.serverID = serverConnectionID
}

func (p *packetBuilder) attemptingToSendUnencryptedStreamData() bool {
	if p.encryptionLevel == earlyData || p.encryptionLevel == application {
		return false
	}
	p.err = newConnectionCloseFrame(qAttemptToSendUnencryptedStreamData, 0, "Cannot send stream data with level: "+p.encryptionLevel.String(), 0)
	return true
}

func hasIETFLongHeader(level encryptionLevel) bool { return level < application }

func minPlaintextPacketSize(pnLength uint8) int {
	return 4 - int(pnLength)
}

func (p *packetCreator) nextSendingPacketNumber() uint64 {
	if p.packetNumber == noPacketNumber {
		return firstSendingPacketNumber
	}
	return p.packetNumber + 1
}

func (p *packetBuilder) hasSoftMaxPacketLength() bool { return p.latchedHardMaxPacketLength != 0 }

func (p *packetBuilder) addPathResponseFrame(dataBuffer []byte) bool {
	frame := quicFrame{typ: fPathResponse, data: bytes.Clone(dataBuffer)}
	return p.addPaddedFrameWithRetry(frame)
}

func (p *packetBuilder) addPaddedFrameWithRetry(frame quicFrame) bool {
	if len(p.frames) != 0 && p.addPaddedSavedFrame(frame, notRetransmission) {
		return true
	}
	if p.delegate != nil && !p.delegate.shouldGeneratePacket(noRetransmittableData, p.now) {
		return false
	}
	return p.addPaddedSavedFrame(frame, notRetransmission)
}

func (p *packetCreator) hasRetryToken() bool { return len(p.token) != 0 }

// FillPacketHeader advances the counter once, immediately before serialization.
func (p *packetCreator) assignPacketNumber(h *packetHeader) uint64 {
	p.packetNumber = p.nextSendingPacketNumber()
	h.packetNumber = p.packetNumber
	return p.packetNumber
}
