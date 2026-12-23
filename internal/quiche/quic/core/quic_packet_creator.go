// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_packet_creator.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"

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

type scopedPacketContextSwitcher struct {
	savedPacketNumber       uint64
	savedPacketNumberLength uint8
	savedEncryptionLevel    encryptionLevel
	packet                  *serializedPacket
}

func (packet *serializedPacket) scopedPacketContextSwitcher(number uint64, length uint8, level encryptionLevel) scopedPacketContextSwitcher {
	scope := scopedPacketContextSwitcher{packet.packetNumber, packet.packetNumberLength, packet.encryptionLevel, packet}
	packet.packetNumber = number
	packet.packetNumberLength = length
	packet.encryptionLevel = level
	return scope
}

func (scope scopedPacketContextSwitcher) restore() {
	scope.packet.packetNumber = scope.savedPacketNumber
	scope.packet.packetNumberLength = scope.savedPacketNumberLength
	scope.packet.encryptionLevel = scope.savedEncryptionLevel
}

// QuicPacketCreator::DelegateInterface. The connection owns send policy,
// packet buffers and the clock. The creator only owns the packet being built.
type packetCreatorDelegate interface {
	getPacketBuffer() []byte
	onSerializedPacket(serializedPacket)
	onUnrecoverableError(QuicErrorCode, string)
	shouldGeneratePacket(retransmittable, handshake bool) bool
	maybeBundleOpportunistically(transmissionType)
	getFlowControlSendWindowSize(uint32) uint64
	getSerializedPacketFate(encryptionLevel) serializedPacketFate
}

// QUICHE uses a single, monotonically increasing sending packet number.
// Acknowledgement, loss and decryption have three separate spaces.
type packetCreator struct {
	delegate            packetCreatorDelegate
	framer              *quicFramer
	random              *QuicheRandom
	maxPacketLength     uint64
	nextMaxPacketLength uint64
	maxPlaintextSize    int

	// QuicFrames is an InlinedVector<QuicFrame, 1>. Only the queue
	// stays with the creator when it hands the packet to the delegate.
	firstQueuedFrame [1]quicFrame
	queuedFrames     []quicFrame

	size                                   int
	serverConnectionID, clientConnectionID connectionID
	packet                                 serializedPacket
	retryToken                             []byte
	pendingPaddingBytes                    uint64
	needsFullPadding                       bool
	nextTransmissionType                   transmissionType
	flusherAttached                        bool
	reserializingInitial                   bool
	latchedHardMaxPacketLength             uint64
	maxDatagramFrameSize                   uint64
}

func newPacketCreator(server connectionID, framer *quicFramer, random *QuicheRandom, delegate packetCreatorDelegate) packetCreator {
	p := packetCreator{
		delegate:           delegate,
		framer:             framer,
		random:             random,
		serverConnectionID: server,
		packet:             newSerializedPacket(noPacketNumber, 1, nil, false),
	}
	p.setMaxPacketLength(DefaultMaxPacketSize)
	return p
}

func (p *packetCreator) setEncrypter(level encryptionLevel, encrypter *quicCrypter) {
	p.framer.setEncrypter(level, encrypter)
	p.maxPlaintextSize = p.framer.getMaxPlaintextSize(int(p.maxPacketLength))
}

func (p *packetCreator) canSetMaxPacketLength() bool {
	return len(p.queuedFrames) == 0
}

func (p *packetCreator) setMaxPacketLength(length uint64) {
	if !p.canSetMaxPacketLength() {
		p.nextMaxPacketLength = length
		return
	}
	if length == p.maxPacketLength {
		return
	}
	p.maxPacketLength = length
	p.maxPlaintextSize = p.framer.getMaxPlaintextSize(int(length))
}

func (p *packetCreator) setMaxDatagramFrameSize(size uint64) {
	// QuicPacketLength is uint16 on every supported target.
	const upperBound = 1<<16 - 1
	if size > upperBound {
		size = upperBound
	}
	p.maxDatagramFrameSize = size
}

func (p *packetCreator) setSoftMaxPacketLength(length int) bool {
	if uint64(length) > p.maxPacketLength {
		return false
	}
	if p.framer.getMaxPlaintextSize(length) < p.packetHeaderSize()+minPlaintextPacketSize(p.packet.packetNumberLength) {
		p.removeSoftMaxPacketLength()
		return false
	}
	p.latchedHardMaxPacketLength = p.maxPacketLength
	p.maxPacketLength = uint64(length)
	p.maxPlaintextSize = p.framer.getMaxPlaintextSize(length)
	return true
}

func (p *packetCreator) updatePacketNumberLength(leastPacketAwaitedByPeer, maxPacketsInFlight uint64) {
	if p.hasPendingFrames() {
		return
	}
	nextPacketNumber := p.nextSendingPacketNumber()
	currentDelta := nextPacketNumber - leastPacketAwaitedByPeer
	delta := max(currentDelta, maxPacketsInFlight)
	packetNumberLength := getMinPacketNumberLength(delta * 4)
	if p.packet.packetNumberLength == packetNumberLength {
		return
	}
	p.packet.packetNumberLength = packetNumberLength
}

func (p *packetCreator) skipNPacketNumbers(count, leastPacketAwaitedByPeer, maxPacketsInFlight uint64) {
	if p.hasPendingFrames() {
		return
	}
	if p.packet.packetNumber > p.packet.packetNumber+count {
		return
	}
	p.packet.packetNumber += count
	p.updatePacketNumberLength(leastPacketAwaitedByPeer, maxPacketsInFlight)
}

func (p *packetCreator) consumeCryptoDataToFillCurrentPacket(level encryptionLevel, writeLength, offset uint64, typ transmissionType, frame *quicFrame) bool {
	var ok bool
	*frame, ok = p.createCryptoFrame(level, writeLength, offset)
	if !ok {
		return false
	}
	p.needsFullPadding = true
	return p.addFrame(*frame, typ)
}

func (p *packetCreator) consumeDataToFillCurrentPacket(id uint32, dataSize, offset uint64, fin bool, typ transmissionType, frame *quicFrame) bool {
	if !p.hasRoomForStreamFrame(id, offset, dataSize) {
		return false
	}
	*frame = p.createStreamFrame(id, dataSize, offset, fin)
	return p.addFrame(*frame, typ)
}

func (p *packetCreator) hasRoomForStreamFrame(id uint32, offset, dataSize uint64) bool {
	minimum := getMinStreamFrameSize(id, offset, true, int(dataSize))
	if p.bytesFree() > minimum {
		return true
	}
	if !p.removeSoftMaxPacketLength() {
		return false
	}
	return p.bytesFree() > minimum
}

func (p *packetCreator) createStreamFrame(id uint32, dataSize, offset uint64, fin bool) quicFrame {
	minFrameSize := getMinStreamFrameSize(id, offset, true, int(dataSize))
	bytesConsumed := min(uint64(p.bytesFree()-minFrameSize), dataSize)
	setFin := fin && bytesConsumed == dataSize
	return newStreamFrame(id, setFin, offset, nil, uint16(bytesConsumed)).quicFrame()
}

func (p *packetCreator) createCryptoFrame(level encryptionLevel, writeLength, offset uint64) (quicFrame, bool) {
	minFrameSize := getMinCryptoFrameSize(offset, int(writeLength))
	if p.bytesFree() <= minFrameSize && (!p.removeSoftMaxPacketLength() || p.bytesFree() <= minFrameSize) {
		return quicFrame{}, false
	}
	maxWriteLength := p.bytesFree() - minFrameSize
	bytesConsumed := min(uint64(maxWriteLength), writeLength)
	return cryptoFrame{level: level, offset: offset, dataLength: uint16(bytesConsumed)}.quicFrame(), true
}

func (p *packetCreator) flushCurrentPacket() {
	if !p.hasPendingFrames() && p.pendingPaddingBytes == 0 {
		return
	}
	// A truncated ACK may fill the rebuilt Initial before AddFrame can
	// append padding. Handing that packet back to the delegate would
	// recursively flush the same coalesced datagram.
	if p.reserializingInitial {
		return
	}
	buffer := p.delegate.getPacketBuffer()
	if buffer == nil {
		buffer = make([]byte, p.maxPacketLength)
	}
	if !p.serializePacket(buffer, true) {
		return
	}
	p.onSerializedPacket()
}

func (p *packetCreator) onSerializedPacket() {
	if p.packet.transmissionType == notRetransmission {
		p.packet.bytesNotRetransmitted = 0
	}
	packet := p.packet
	p.clearPacket()
	p.removeSoftMaxPacketLength()
	p.delegate.onSerializedPacket(packet)
	if p.nextMaxPacketLength != 0 {
		p.setMaxPacketLength(p.nextMaxPacketLength)
		p.nextMaxPacketLength = 0
	}
}

// Preserve the sequence and encryption level across the move to the delegate.
func (p *packetCreator) clearPacket() {
	level := p.packet.encryptionLevel
	p.packet = newSerializedPacket(p.packet.packetNumber, p.packet.packetNumberLength, nil, false)
	p.packet.encryptionLevel = level
	p.queuedFrames = nil
	p.firstQueuedFrame[0] = quicFrame{}
	p.size = 0
	p.needsFullPadding = false
}

func (p *packetCreator) reserializeInitialPacketInCoalescedPacket(packet *serializedPacket, paddingSize int, dst []byte) int {
	if p.hasPendingFrames() {
		return 0
	}
	// FillPacketHeader advances the packet number before writing it.
	defer p.packet.scopedPacketContextSwitcher(packet.packetNumber-1, packet.packetNumberLength, packet.encryptionLevel).restore()
	p.reserializingInitial = true
	defer func() {
		p.clearPacket()
		p.reserializingInitial = false
	}()
	for _, frame := range packet.nonretransmittableFrames {
		if !p.addFrame(frame, packet.transmissionType) {
			return 0
		}
	}
	for _, frame := range packet.retransmittableFrames {
		if !p.addFrame(frame, packet.transmissionType) {
			return 0
		}
	}
	if paddingSize > 0 {
		if !p.addFrame(paddingFrame{numPaddingBytes: int32(paddingSize)}.quicFrame(), packet.transmissionType) {
			return 0
		}
	}
	if !p.serializePacket(dst, false) {
		return 0
	}
	return len(p.packet.encryptedBuffer)
}

// The short tail of a fast-path write also uses the direct writer. Padding
// precedes STREAM, so its length field can be omitted.
func (p *packetCreator) createAndSerializeStreamFrame(id uint32, writeLength, iovOffset, streamOffset uint64, fin bool, typ transmissionType) uint64 {
	level := p.packet.encryptionLevel
	header := p.fillPacketHeader(level, p.packet.packetNumberLength)
	p.packet.fate = p.delegate.getSerializedPacketFate(level)
	encryptedBuffer := p.delegate.getPacketBuffer()
	if encryptedBuffer == nil {
		encryptedBuffer = make([]byte, p.maxPacketLength)
	}

	writer := newWriter(encryptedBuffer)
	lengthFieldOffset, ok := p.framer.appendIETFPacketHeader(&header, &writer)
	if !ok {
		return 0
	}
	remainingDataSize := writeLength - iovOffset
	minFrameSize := getMinStreamFrameSize(id, streamOffset, true, int(remainingDataSize))
	availableSize := p.maxPlaintextSize - writer.Length() - minFrameSize
	if availableSize <= 0 {
		return 0
	}
	bytesConsumed := min(uint64(availableSize), remainingDataSize)
	plaintextBytesWritten := minFrameSize + int(bytesConsumed)
	minPlaintextSize := minPlaintextPacketSize(p.packet.packetNumberLength)
	needsPadding := plaintextBytesWritten < minPlaintextSize

	setFin := fin && bytesConsumed == remainingDataSize
	frame := newStreamFrame(id, setFin, streamOffset, nil, uint16(bytesConsumed))
	if needsPadding {
		if !writer.WritePaddingBytes(minPlaintextSize - plaintextBytesWritten) {
			return 0
		}
		needsPadding = false
	}
	omitFrameLength := !needsPadding
	stream := frame.quicFrame()
	if !p.framer.appendIETFFrameType(&stream, omitFrameLength, &writer) {
		return 0
	}
	if !p.framer.appendIETFStreamFrame(frame, omitFrameLength, &writer) {
		return 0
	}
	if !p.framer.writeIETFLongHeaderLength(&header, &writer, lengthFieldOffset, level) {
		return 0
	}
	p.packet.transmissionType = typ
	encrypted, ok := p.framer.encryptInPlace(level, p.packet.packetNumber, header.getPacketHeaderSize(), writer.Length(), encryptedBuffer)
	if !ok {
		return 0
	}
	p.size = 0
	p.packet.encryptedBuffer = encrypted
	p.packet.retransmittableFrames = append(p.packet.retransmittableFrames, stream)
	p.onSerializedPacket()
	return bytesConsumed
}

func (p *packetCreator) hasPendingFrames() bool {
	return len(p.queuedFrames) != 0
}

func (p *packetCreator) hasPendingRetransmittableFrames() bool {
	return len(p.packet.retransmittableFrames) != 0
}

func (p *packetCreator) hasPendingStreamFramesOfStream(id uint32) bool {
	for _, frame := range p.packet.retransmittableFrames {
		if frame.typ == frameStream && frame.streamFrame.streamID == id {
			return true
		}
	}
	return false
}

func (p *packetCreator) expansionOnNewFrame() int {
	if len(p.queuedFrames) == 0 {
		return 0
	}
	return expansionOnNewFrameWithLastFrame(&p.queuedFrames[len(p.queuedFrames)-1])
}

func expansionOnNewFrameWithLastFrame(last *quicFrame) int {
	if last.typ == frameDatagram {
		return common.GetVarInt62Len(uint64(last.datagramFrame.datagramLength))
	}
	if last.typ != frameStream {
		return 0
	}
	return common.GetVarInt62Len(uint64(last.streamFrame.dataLength))
}

func (p *packetCreator) bytesFree() int {
	return p.maxPlaintextSize - min(p.maxPlaintextSize, p.packetSize()+p.expansionOnNewFrame())
}

func (p *packetCreator) bytesFreeForPadding() int {
	consumed := p.packetSize()
	return p.maxPlaintextSize - min(p.maxPlaintextSize, consumed)
}

func (p *packetCreator) packetSize() int {
	if len(p.queuedFrames) == 0 {
		return p.packetHeaderSize()
	}
	return p.size
}

func (p *packetCreator) addPaddedSavedFrame(frame quicFrame, typ transmissionType) bool {
	if p.addFrame(frame, typ) {
		p.needsFullPadding = true
		return true
	}
	return false
}

func (p *packetCreator) maybeBuildDataPacketWithChaosProtection(header *packetHeader, dst []byte) (int, bool) {
	if p.packet.encryptionLevel != initial || p.framer.dataProducer == nil || p.random == nil {
		return 0, false
	}
	c := newChaosProtector(len(dst), p.packet.encryptionLevel, p.framer, p.random)
	return c.buildDataPacket(header, p.queuedFrames, dst)
}

func (p *packetCreator) serializePacket(dst []byte, allowPadding bool) bool {
	if p.packet.encryptedBuffer != nil {
		p.delegate.onUnrecoverableError(qFailedToSerializePacket, "Packet's encrypted buffer is not empty before serialization")
		return false
	}
	// ScopedSerializationFailureHandler clears queued_frames_ on every exit.
	defer func() {
		p.queuedFrames = nil
		if p.packet.encryptedBuffer == nil {
			p.firstQueuedFrame[0] = quicFrame{}
			p.delegate.onUnrecoverableError(qFailedToSerializePacket, "Failed to SerializePacket.")
		}
	}()
	header := p.fillPacketHeader(p.packet.encryptionLevel, p.packet.packetNumberLength)
	if p.delegate != nil {
		p.packet.fate = p.delegate.getSerializedPacketFate(p.packet.encryptionLevel)
	}
	if allowPadding {
		p.maybeAddPadding()
	}
	level := p.packet.encryptionLevel
	if p.framer.encrypter[level] == nil {
		return false
	}
	if p.size == 0 || p.size > len(dst) {
		return false
	}
	plaintext := dst[:p.size]
	length, protected := p.maybeBuildDataPacketWithChaosProtection(&header, plaintext)
	if !protected {
		length = p.framer.buildDataPacket(&header, p.queuedFrames, plaintext, level)
	}
	if length == 0 {
		return false
	}
	possiblyTruncatedByLength := p.size == p.maxPlaintextSize && len(p.queuedFrames) == 1 && p.queuedFrames[0].typ == frameAck
	if !possiblyTruncatedByLength && length != p.size {
		return false
	}
	encrypted, ok := p.framer.encryptInPlace(level, p.packet.packetNumber, header.getPacketHeaderSize(), length, dst)
	if !ok {
		return false
	}
	p.size = 0
	p.packet.encryptedBuffer = encrypted
	return true
}

func (p *packetCreator) serializeCoalescedPacket(c *coalescedPacket, dst []byte) int {
	if p.hasPendingFrames() || int(c.limit) > len(dst) {
		return 0
	}
	p.removeSoftMaxPacketLength()
	dst = dst[:c.limit]
	packetLength := 0
	if c.containsPacketOfEncryptionLevel(initial) {
		paddingSize := int(c.limit - c.length)
		initialLength := p.reserializeInitialPacketInCoalescedPacket(c.initialPacket, paddingSize, dst)
		if initialLength == 0 {
			return 0
		}
		packetLength += initialLength
	}
	n, ok := c.copyEncryptedBuffers(dst[packetLength:])
	if !ok {
		return 0
	}
	packetLength += n
	return packetLength
}

func (p *packetCreator) getSourceConnectionIDIncluded(level encryptionLevel) connectionIDIncluded {
	if hasIETFLongHeader(level) {
		return connectionIDPresent
	}
	return connectionIDAbsent
}

// PacketHeaderSize is also used while a packet is queued. Only
// FillPacketHeader at serialization may advance the packet number.
func (p *packetCreator) packetHeaderSize() int {
	level := p.packet.encryptionLevel
	packetNumberLength := p.packet.packetNumberLength
	return getPacketHeaderSize(len(p.serverConnectionID),
		getIncludedConnectionIDLength(p.clientConnectionID, p.getSourceConnectionIDIncluded(level)),
		includeVersionInHeader(level), packetNumberLength,
		p.getRetryTokenLengthLength(level), len(p.getRetryToken(level)), getLengthLength(level))
}

func (p *packetCreator) getRetryTokenLengthLength(level encryptionLevel) uint8 {
	if hasIETFLongHeader(level) && encryptionLevelToLongHeaderType(level) == initialPacket {
		return uint8(common.GetVarInt62Len(uint64(len(p.getRetryToken(level)))))
	}
	return 0
}

func (p *packetCreator) getRetryToken(level encryptionLevel) []byte {
	if hasIETFLongHeader(level) && encryptionLevelToLongHeaderType(level) == initialPacket {
		return p.retryToken
	}
	return nil
}

func (p *packetCreator) setRetryToken(token []byte) {
	p.retryToken = bytes.Clone(token)
}

func (p *packetCreator) consumeRetransmittableControlFrame(frame quicFrame) bool {
	p.maybeBundleOpportunistically()
	if p.hasPendingFrames() {
		if p.addFrame(frame, p.nextTransmissionType) {
			return true
		}
	}
	if frame.typ != framePing && frame.typ != frameConnectionClose &&
		!p.delegate.shouldGeneratePacket(hasRetransmittableData, notHandshake) {
		return false
	}
	return p.addFrame(frame, p.nextTransmissionType)
}

func (p *packetCreator) maybeBundleOpportunistically() {
	// A nested write may set a different transmission type.
	nextTransmissionType := p.nextTransmissionType
	p.delegate.maybeBundleOpportunistically(nextTransmissionType)
	p.nextTransmissionType = nextTransmissionType
}

func (p *packetCreator) consumeData(id uint32, writeLength, offset uint64, fin bool) (uint64, bool) {
	p.maybeBundleOpportunistically()
	if p.nextTransmissionType == notRetransmission {
		if sendWindow := p.delegate.getFlowControlSendWindowSize(id); writeLength > sendWindow {
			writeLength = sendWindow
			fin = false
		}
	}
	var totalBytesConsumed uint64
	var finConsumed bool
	if !p.hasRoomForStreamFrame(id, offset, writeLength) {
		p.flushCurrentPacket()
	}
	if !fin && writeLength == 0 {
		return 0, false
	}
	runFastPath := !p.hasPendingFrames() &&
		writeLength-totalBytesConsumed > maxOutgoingPacketSize &&
		!p.hasSoftMaxPacketLength()
	for !runFastPath && p.delegate.shouldGeneratePacket(hasRetransmittableData, notHandshake) {
		var frame quicFrame
		if !p.consumeDataToFillCurrentPacket(id, writeLength-totalBytesConsumed,
			offset+totalBytesConsumed, fin, p.nextTransmissionType, &frame) {
			return 0, false
		}
		bytesConsumed := uint64(frame.streamFrame.dataLength)
		totalBytesConsumed += bytesConsumed
		finConsumed = fin && totalBytesConsumed == writeLength
		if totalBytesConsumed == writeLength {
			break
		}
		p.flushCurrentPacket()
		runFastPath = !p.hasPendingFrames() &&
			writeLength-totalBytesConsumed > maxOutgoingPacketSize &&
			!p.hasSoftMaxPacketLength()
	}
	if runFastPath {
		return p.consumeDataFastPath(id, writeLength, offset, fin, totalBytesConsumed)
	}
	return totalBytesConsumed, finConsumed
}

func (p *packetCreator) consumeDataFastPath(id uint32, writeLength, offset uint64, fin bool, totalBytesConsumed uint64) (uint64, bool) {
	if p.attemptingToSendUnencryptedStreamData() {
		return totalBytesConsumed, fin && totalBytesConsumed == writeLength
	}
	for totalBytesConsumed < writeLength && p.delegate.shouldGeneratePacket(hasRetransmittableData, notHandshake) {
		bytesConsumed := p.createAndSerializeStreamFrame(id, writeLength, totalBytesConsumed, offset+totalBytesConsumed, fin, p.nextTransmissionType)
		if bytesConsumed == 0 {
			p.delegate.onUnrecoverableError(qFailedToSerializePacket, "Failed in CreateAndSerializeStreamFrame.")
			break
		}
		totalBytesConsumed += bytesConsumed
	}
	return totalBytesConsumed, fin && totalBytesConsumed == writeLength
}

func (p *packetCreator) generateRemainingCryptoFrames(level encryptionLevel, writeLength, offset, totalBytesConsumed uint64) uint64 {
	for totalBytesConsumed < writeLength && p.delegate.shouldGeneratePacket(hasRetransmittableData, isHandshake) {
		var frame quicFrame
		if !p.consumeCryptoDataToFillCurrentPacket(level, writeLength-totalBytesConsumed,
			offset+totalBytesConsumed, p.nextTransmissionType, &frame) {
			return 0
		}
		totalBytesConsumed += uint64(frame.cryptoFrame.dataLength)
		if level != initial || uint64(frame.cryptoFrame.dataLength) < writeLength {
			p.flushCurrentPacket()
		}
	}
	return totalBytesConsumed
}

func (p *packetCreator) multiPacketChaosProtect(level encryptionLevel, writeLength int, offset uint64) (uint64, interval) {
	if level != initial || p.framer.dataProducer == nil || p.random == nil || offset != 0 || writeLength == 0 ||
		!p.delegate.shouldGeneratePacket(hasRetransmittableData, isHandshake) {
		return 0, interval{}
	}
	minCryptoFrameSize := getMinCryptoFrameSize(offset+uint64(writeLength)-1, writeLength)
	if p.bytesFree() < 2*minCryptoFrameSize {
		return 0, interval{}
	}
	maxCryptoDataLengthFirstPacket := p.bytesFree() - 2*minCryptoFrameSize
	if p.maxPlaintextSize < p.packetHeaderSize()+minCryptoFrameSize {
		return 0, interval{}
	}
	maxCryptoDataLengthOtherPackets := p.maxPlaintextSize - p.packetHeaderSize() - minCryptoFrameSize
	if writeLength <= maxCryptoDataLengthFirstPacket {
		return 0, interval{}
	}
	if maxCryptoDataLengthOtherPackets < maxCryptoDataLengthFirstPacket || maxCryptoDataLengthOtherPackets == 0 {
		return 0, interval{}
	}
	firstPacketOccupiedSpace := maxCryptoDataLengthOtherPackets - maxCryptoDataLengthFirstPacket
	numPackets := (writeLength + firstPacketOccupiedSpace + maxCryptoDataLengthOtherPackets - 1) / maxCryptoDataLengthOtherPackets
	dataInOtherPackets := (writeLength + firstPacketOccupiedSpace + numPackets - 1) / numPackets
	if dataInOtherPackets < firstPacketOccupiedSpace {
		return 0, interval{}
	}
	dataInFirstPacket := dataInOtherPackets - firstPacketOccupiedSpace
	const minFirstFrameLength, firstFrameLengthRandom = 55, 32
	firstFrameLength := minFirstFrameLength + int(p.random.insecureRandUint64()%firstFrameLengthRandom)
	if writeLength <= firstFrameLength {
		return 0, interval{}
	}
	if dataInFirstPacket <= firstFrameLength {
		return 0, interval{}
	}
	lastFrameLength := dataInFirstPacket - firstFrameLength
	firstFrame, ok := p.createCryptoFrame(level, uint64(firstFrameLength), offset)
	if !ok {
		return 0, interval{}
	}
	totalBytesConsumed := uint64(firstFrameLength)
	lastOffset := offset + uint64(writeLength-lastFrameLength)
	lastFrame, ok := p.createCryptoFrame(level, uint64(lastFrameLength), lastOffset)
	if !ok {
		return 0, interval{}
	}
	if !p.addFrame(firstFrame, p.nextTransmissionType) {
		return 0, interval{}
	}
	if !p.addFrame(lastFrame, p.nextTransmissionType) {
		return 0, interval{}
	}
	p.needsFullPadding = true
	p.flushCurrentPacket()
	p.removeSoftMaxPacketLength()
	remainingBytesConsumed := p.generateRemainingCryptoFrames(level, uint64(writeLength-lastFrameLength), offset, totalBytesConsumed)
	if remainingBytesConsumed == 0 {
		return 0, interval{}
	}
	// A batch or pacing limit can suspend this call between datagrams.
	// Keep the precise gap alongside QUICHE's total byte count.
	return remainingBytesConsumed + uint64(lastFrameLength), interval{offset + remainingBytesConsumed, lastOffset}
}

func (p *packetCreator) consumeCryptoData(level encryptionLevel, writeLength, offset uint64) (uint64, interval) {
	p.maybeBundleOpportunistically()
	if p.hasPendingRetransmittableFrames() && level != initial {
		p.flushCurrentPacket()
	}
	totalBytesConsumed, gap := p.multiPacketChaosProtect(level, int(writeLength), offset)
	if totalBytesConsumed == 0 {
		totalBytesConsumed = p.generateRemainingCryptoFrames(level, writeLength, offset, totalBytesConsumed)
	}
	if level != initial {
		p.flushCurrentPacket()
	}
	return totalBytesConsumed, gap
}

func (p *packetCreator) flushAckFrame(frame quicFrame) bool {
	if p.hasPendingFrames() {
		if p.addFrame(frame, p.nextTransmissionType) {
			return true
		}
	}
	if !p.delegate.shouldGeneratePacket(noRetransmittableData, notHandshake) {
		return false
	}
	// The IETF client has one ACK and no STOP_WAITING. On a fresh
	// packet the framer can truncate the ACK to fit.
	p.addFrame(frame, p.nextTransmissionType)
	return true
}

func (p *packetCreator) flush() {
	p.flushCurrentPacket()
	p.sendRemainingPendingPadding()
	p.flusherAttached = false
}

func (p *packetCreator) sendRemainingPendingPadding() {
	for p.pendingPaddingBytes > 0 && !p.hasPendingFrames() && p.delegate.shouldGeneratePacket(noRetransmittableData, notHandshake) {
		p.flushCurrentPacket()
	}
}

func (p *packetCreator) setTransmissionType(typ transmissionType) {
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

func (p *packetCreator) fillPacketHeader(level encryptionLevel, packetNumberLength uint8) packetHeader {
	header := newPacketHeader()
	header.destinationConnectionID = p.serverConnectionID
	header.destinationConnectionIDIncluded = connectionIDPresent
	header.sourceConnectionID = p.clientConnectionID
	header.sourceConnectionIDIncluded = p.getSourceConnectionIDIncluded(level)
	header.versionFlag = includeVersionInHeader(level)
	p.packet.packetNumber = p.nextSendingPacketNumber()
	header.packetNumber = p.packet.packetNumber
	header.packetNumberLength = packetNumberLength
	header.retryTokenLengthLength = p.getRetryTokenLengthLength(level)
	header.retryToken = p.getRetryToken(level)
	header.lengthLength = getLengthLength(level)
	// Spin is disabled by default in this client. Keep form and version for
	// the common packet-header reader and writer.
	if !header.versionFlag {
		header.form = ietfShortHeaderPacket
		return header
	}
	header.form = ietfLongHeaderPacket
	header.version = p.framer.version
	header.longPacketType = encryptionLevelToLongHeaderType(level)
	return header
}

func (p *packetCreator) getSerializedFrameLength(frame *quicFrame) int {
	length := p.framer.getSerializedFrameLength(frame, p.bytesFree(), len(p.queuedFrames) == 0, true)
	if length == 0 {
		return 0
	}
	frameBytes := p.packetSize() - p.packetHeaderSize() + p.expansionOnNewFrame() + length
	minimum := minPlaintextPacketSize(p.packet.packetNumberLength)
	if frameBytes >= minimum {
		return length
	}
	if p.bytesFree() < length {
		return 0
	}
	bytesFree := p.bytesFree() - length
	extraBytesNeeded := max(1+expansionOnNewFrameWithLastFrame(frame), minimum-frameBytes)
	if bytesFree < extraBytesNeeded {
		return 0
	}
	return length
}

func (p *packetCreator) addFrame(frame quicFrame, typ transmissionType) bool {
	if frame.typ == frameStream && p.attemptingToSendUnencryptedStreamData() {
		return false
	}
	if frame.typ == frameStream {
		if p.maybeCoalesceStreamFrame(frame.streamFrame) {
			return true
		}
	}
	frameLen := p.getSerializedFrameLength(&frame)
	if frameLen == 0 && p.removeSoftMaxPacketLength() {
		frameLen = p.getSerializedFrameLength(&frame)
	}
	if frameLen == 0 {
		p.flushCurrentPacket()
		return false
	}
	if len(p.queuedFrames) == 0 {
		p.size = p.packetHeaderSize()
		p.queuedFrames = p.firstQueuedFrame[:0]
	}
	p.size += p.expansionOnNewFrame() + frameLen
	if isRetransmittableFrame(frame.typ) {
		p.packet.retransmittableFrames = append(p.packet.retransmittableFrames, frame)
		p.queuedFrames = append(p.queuedFrames, frame)
		if isHandshakeFrame(frame) {
			p.packet.hasCryptoHandshake = true
		}
	} else {
		if frame.typ == framePadding && frame.paddingFrame.numPaddingBytes == -1 {
			p.packet.nonretransmittableFrames = append(p.packet.nonretransmittableFrames, paddingFrame{numPaddingBytes: int32(frameLen)}.quicFrame())
		} else {
			p.packet.nonretransmittableFrames = append(p.packet.nonretransmittableFrames, frame)
		}
		p.queuedFrames = append(p.queuedFrames, frame)
	}
	if frame.typ == frameAck {
		p.packet.hasAck = true
		p.packet.largestAcked = largestAcked(frame.ackFrame)
		if frame.ackFrame.ecnCounters != nil {
			p.packet.hasAckECN = true
		}
	} else if frame.typ == frameAckFrequency {
		p.packet.hasAckFrequency = true
	} else if frame.typ == frameDatagram {
		p.packet.hasDatagram = true
	}
	if typ == notRetransmission {
		p.packet.bytesNotRetransmitted += uint64(frameLen)
	} else if isRetransmittableFrame(frame.typ) {
		p.packet.transmissionType = typ
	}
	return true
}

func (p *packetCreator) maybeAddExtraPaddingForHeaderProtection() {
	if p.needsFullPadding {
		return
	}
	frameBytes := p.packetSize() - p.packetHeaderSize()
	minimum := minPlaintextPacketSize(p.packet.packetNumberLength)
	if frameBytes >= minimum {
		return
	}
	minHeaderProtectionPadding := uint64(minimum - frameBytes)
	p.pendingPaddingBytes = max(p.pendingPaddingBytes, minHeaderProtectionPadding)
}

// HasRoomForStreamFrame and CreateStreamFrame have already reserved a
// STREAM header. Merging does not add that reservation to this write.
func (p *packetCreator) maybeCoalesceStreamFrame(frame streamFrame) bool {
	if len(p.queuedFrames) == 0 || p.queuedFrames[len(p.queuedFrames)-1].typ != frameStream {
		return false
	}
	candidate := &p.queuedFrames[len(p.queuedFrames)-1].streamFrame
	if candidate.streamID != frame.streamID || candidate.offset+uint64(candidate.dataLength) != frame.offset || int(frame.dataLength) > p.bytesFree() {
		return false
	}
	candidate.dataLength += frame.dataLength
	candidate.fin = frame.fin
	retransmittable := &p.packet.retransmittableFrames[len(p.packet.retransmittableFrames)-1].streamFrame
	retransmittable.dataLength = candidate.dataLength
	retransmittable.fin = candidate.fin
	p.size += int(frame.dataLength)
	return true
}

func (p *packetCreator) removeSoftMaxPacketLength() bool {
	if p.latchedHardMaxPacketLength == 0 {
		return false
	}
	if !p.canSetMaxPacketLength() {
		return false
	}
	p.setMaxPacketLength(p.latchedHardMaxPacketLength)
	p.latchedHardMaxPacketLength = 0
	return true
}

func (p *packetCreator) maybeAddPadding() {
	if p.bytesFreeForPadding() == 0 {
		return
	}
	if p.packet.fate == coalescePacket {
		p.needsFullPadding = false
	}
	p.maybeAddExtraPaddingForHeaderProtection()
	if !p.needsFullPadding && p.pendingPaddingBytes == 0 {
		return
	}
	paddingBytes := -1
	if !p.needsFullPadding {
		paddingBytes = int(min(p.pendingPaddingBytes, uint64(p.bytesFreeForPadding())))
		p.pendingPaddingBytes -= uint64(paddingBytes)
	}
	if len(p.queuedFrames) != 0 {
		if p.needsFullPadding {
			paddingBytes = p.bytesFreeForPadding()
		}
		frame := paddingFrame{numPaddingBytes: int32(paddingBytes)}.quicFrame()
		p.queuedFrames = append(p.queuedFrames, quicFrame{})
		copy(p.queuedFrames[1:], p.queuedFrames[:len(p.queuedFrames)-1])
		p.queuedFrames[0] = frame
		p.size += paddingBytes
		p.packet.nonretransmittableFrames = append(p.packet.nonretransmittableFrames, frame)
		if p.packet.transmissionType == notRetransmission {
			p.packet.bytesNotRetransmitted += uint64(paddingBytes)
		}
	} else {
		p.addFrame(paddingFrame{numPaddingBytes: int32(paddingBytes)}.quicFrame(), p.packet.transmissionType)
	}
}

func includeVersionInHeader(level encryptionLevel) bool { return level < application }

func (p *packetCreator) setServerConnectionID(serverConnectionID connectionID) {
	p.serverConnectionID = serverConnectionID
}

func (p *packetCreator) attemptingToSendUnencryptedStreamData() bool {
	if p.packet.encryptionLevel == earlyData || p.packet.encryptionLevel == application {
		return false
	}
	p.delegate.onUnrecoverableError(qAttemptToSendUnencryptedStreamData, "Cannot send stream data with level: "+p.packet.encryptionLevel.String())
	return true
}

func hasIETFLongHeader(level encryptionLevel) bool { return level < application }

func minPlaintextPacketSize(pnLength uint8) int {
	return 4 - int(pnLength)
}

func (p *packetCreator) nextSendingPacketNumber() uint64 {
	if p.packet.packetNumber == noPacketNumber {
		return firstSendingPacketNumber
	}
	return p.packet.packetNumber + 1
}

func (p *packetCreator) hasSoftMaxPacketLength() bool { return p.latchedHardMaxPacketLength != 0 }

func (p *packetCreator) addPathResponseFrame(dataBuffer pathFrameBuffer) bool {
	frame := pathResponseFrame{dataBuffer: dataBuffer}.quicFrame()
	return p.addPaddedFrameWithRetry(frame)
}

func (p *packetCreator) addPaddedFrameWithRetry(frame quicFrame) bool {
	if p.hasPendingFrames() {
		if p.addPaddedSavedFrame(frame, notRetransmission) {
			return true
		}
	}
	if !p.delegate.shouldGeneratePacket(noRetransmittableData, notHandshake) {
		return false
	}
	// A path frame always fits in a fresh packet.
	p.addPaddedSavedFrame(frame, notRetransmission)
	return true
}

func (p *packetCreator) hasRetryToken() bool { return len(p.retryToken) != 0 }
