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
	framer                                 *quicFramer
	random                                 *quicheRandom
	maxPacketLength                        uint64
	nextMaxPacketLength                    uint64
	maxPlaintextSize                       int
	serverConnectionID, clientConnectionID connectionID

	// The sequence fields of packet_ survive a move of the current packet.
	packetNumber         uint64
	packetNumberLength   uint8
	packet               packetBuilder
	nextTransmissionType transmissionType
	retryToken           []byte
	flusherAttached      bool
	maxDatagramFrameSize uint64
}

// One builder holds the frames of the current packet across nested writes.
// As in QuicPacketCreator, size counts plaintext bytes and limit is the
// maximum ciphertext size. Only a successful write sets encryptedBuffer.
type packetBuilder struct {
	creator                 *packetCreator
	limit, maxPlaintextSize int
	queuedFrames            []quicFrame
	size                    int
	serializedPacket
	pendingPaddingBytes        uint64
	needsFullPadding           bool
	latchedHardMaxPacketLength uint64

	headerSize int
	err        error

	// The live queue and its flush use the connection's delegate.
	// Reserializing a coalesced Initial must not query the live connection.
	delegate *quicConnection
	now      time.Time
}

func newPacketCreator(random *quicheRandom, framer *quicFramer, server connectionID) packetCreator {
	p := packetCreator{random: random, framer: framer, packetNumber: noPacketNumber, packetNumberLength: 1, serverConnectionID: server}
	p.setMaxPacketLength(defaultMaxPacketSize)
	return p
}

func (p *packetCreator) setEncrypter(level encryptionLevel, encrypter *packetCrypter) {
	p.framer.setEncrypter(level, encrypter)
	p.maxPlaintextSize = p.framer.getMaxPlaintextSize(int(p.maxPacketLength))
}

func (p *packetCreator) startPacket(level encryptionLevel, n uint8, limit int) packetBuilder {
	packet := newSerializedPacket(noPacketNumber, n, nil, false)
	packet.encryptionLevel = level
	maxPlaintextSize := p.maxPlaintextSize
	if limit != int(p.maxPacketLength) {
		maxPlaintextSize = p.framer.getMaxPlaintextSize(limit)
	}
	return packetBuilder{
		serializedPacket: packet,
		headerSize:       p.packetHeaderSize(level, n),
		creator:          p,
		limit:            limit,
		maxPlaintextSize: maxPlaintextSize,
	}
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
	return len(p.queuedFrames) == 0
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
	if b.creator != nil {
		current = uint64(b.limit)
	}
	if length == current {
		return
	}
	plain := p.framer.getMaxPlaintextSize(int(length))
	if b.creator != nil {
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
	if p.creator.framer.getMaxPlaintextSize(length) < p.headerSize+minPlaintextPacketSize(p.packetNumberLength) {
		p.removeSoftMaxPacketLength()
		return false
	}
	p.latchedHardMaxPacketLength = uint64(p.limit)
	p.limit = length
	p.maxPlaintextSize = p.creator.framer.getMaxPlaintextSize(length)
	return true
}

// Move the packet out of the creator before calling the delegate. A
// nested write can then start a new packet without the old soft limit.
func (p *packetCreator) onSerializedPacket(delegate *quicConnection, current *packetBuilder, now time.Time) error {
	if current.transmissionType == notRetransmission {
		current.bytesNotRetransmitted = 0
	}
	packet := *current
	*current = packetBuilder{}
	packet.delegate = nil
	err := delegate.onSerializedPacket(&packet, now)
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
	if len(p.queuedFrames) == 0 && p.pendingPaddingBytes == 0 {
		*p = packetBuilder{}
		return nil
	}
	buffer := conn.coalescedPacket.getPacketBuffer(p.limit)
	p.delegate = conn
	if !p.serializePacket(buffer, true) {
		if p.err != nil {
			return p.err
		}
		return newConnectionCloseFrame(qFailedToSerializePacket, 0, "Failed to serialize packet", 0)
	}
	return conn.packetCreator.onSerializedPacket(conn, p, now)
}

func (p *packetCreator) hasPendingFrames() bool {
	return len(p.packet.queuedFrames) != 0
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
	return quicFrame{
		typ:        fStream,
		id:         id,
		fin:        setFin,
		offset:     offset,
		dataLength: uint16(bytesConsumed),
	}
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

func (p *packetCreator) reserializeInitialPacketInCoalescedPacket(packet *packetBuilder, paddingSize int, dst []byte) ([]byte, bool) {
	if p.hasPendingFrames() {
		return nil, false
	}
	// ScopedPacketContextSwitcher. The temporary builder owns the level
	// and width. FillPacketHeader advances the creator's packet number.
	savedPacketNumber := p.packetNumber
	p.packetNumber = packet.packetNumber - 1
	defer func() { p.packetNumber = savedPacketNumber }()
	rebuilt := p.startPacket(packet.encryptionLevel, packet.packetNumberLength, len(dst))
	for _, frame := range packet.nonretransmittableFrames {
		if !rebuilt.addFrame(frame, packet.transmissionType) {
			return nil, false
		}
	}
	for _, frame := range packet.queuedFrames {
		if !rebuilt.addFrame(frame, packet.transmissionType) {
			return nil, false
		}
	}
	if paddingSize > 0 {
		if !rebuilt.addFrame(quicFrame{typ: fPadding, value: uint64(paddingSize)}, packet.transmissionType) {
			return nil, false
		}
	}
	if !rebuilt.serializePacket(dst, false) {
		return nil, false
	}
	return rebuilt.encryptedBuffer, true
}

// The short tail of a fast-path write also uses the direct writer. Padding
// precedes STREAM, so its length field can be omitted.
func (creator *packetCreator) createAndSerializeStreamFrame(id uint32, writeLength, iovOffset, streamOffset uint64, fin bool, typ transmissionType) uint64 {
	p := &creator.packet
	level := p.encryptionLevel
	header := creator.fillPacketHeader(level, p.packetNumberLength)
	p.packetNumber = header.packetNumber
	var encryptedBuffer []byte
	if p.delegate != nil {
		p.fate = p.delegate.getSerializedPacketFate(level)
		encryptedBuffer = p.delegate.coalescedPacket.getPacketBuffer(p.limit)
	}
	if encryptedBuffer == nil {
		encryptedBuffer = make([]byte, p.limit)
	}

	writer := newWriter(encryptedBuffer)
	lengthFieldOffset, ok := creator.framer.appendIETFPacketHeader(&header, &writer)
	if !ok {
		return 0
	}
	remainingDataSize := writeLength - iovOffset
	minFrameSize := getMinStreamFrameSize(id, streamOffset, true, int(remainingDataSize))
	availableSize := p.maxPlaintextSize - writer.Length() - minFrameSize
	if availableSize <= 0 {
		return 0
	}
	bytesConsumed := minBytes(uint64(availableSize), remainingDataSize)
	plaintextBytesWritten := minFrameSize + int(bytesConsumed)
	minPlaintextSize := minPlaintextPacketSize(p.packetNumberLength)
	needsPadding := plaintextBytesWritten < minPlaintextSize

	setFin := fin && bytesConsumed == remainingDataSize
	frame := quicFrame{typ: fStream, id: id, fin: setFin, offset: streamOffset, dataLength: uint16(bytesConsumed)}
	if needsPadding {
		if !writer.WritePaddingBytes(minPlaintextSize - plaintextBytesWritten) {
			return 0
		}
		needsPadding = false
	}
	omitFrameLength := !needsPadding
	if !creator.framer.appendIETFFrameType(frame, omitFrameLength, &writer) {
		return 0
	}
	if !creator.framer.appendIETFStreamFrame(frame, omitFrameLength, &writer) {
		return 0
	}
	if !creator.framer.writeIETFLongHeaderLength(&header, &writer, lengthFieldOffset, level) {
		return 0
	}
	p.transmissionType = typ
	encrypted, ok := creator.framer.encryptInPlace(level, p.packetNumber, header.getPacketHeaderSize(), writer.Length(), encryptedBuffer)
	if !ok {
		return 0
	}
	p.size = 0
	p.encryptedBuffer = encrypted
	p.retransmittableFrames = append(p.retransmittableFrames, frame.record())
	if p.delegate != nil {
		if err := creator.onSerializedPacket(p.delegate, p, p.now); err != nil {
			p.err = err
			return 0
		}
	}
	return bytesConsumed
}

func (p *packetBuilder) expansionOnNewFrame() int {
	if len(p.queuedFrames) == 0 {
		return 0
	}
	return expansionOnNewFrameWithLastFrame(p.queuedFrames[len(p.queuedFrames)-1])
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
	if len(p.queuedFrames) == 0 {
		return p.headerSize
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

func (p *packetBuilder) maybeBuildDataPacketWithChaosProtection(header *packetHeader, dst []byte) (int, bool) {
	if p.encryptionLevel != initial || p.creator.framer.dataProducer == nil || p.creator.random == nil {
		return 0, false
	}
	c := newChaosProtector(len(dst), p.encryptionLevel, p.creator.framer, p.creator.random)
	return c.buildDataPacket(header, p.queuedFrames, dst)
}

func (p *packetBuilder) serializePacket(dst []byte, allowPadding bool) bool {
	if p.encryptedBuffer != nil {
		p.err = newConnectionCloseFrame(qFailedToSerializePacket, 0, "Packet's encrypted buffer is not empty before serialization", 0)
		return false
	}
	if p.err != nil {
		return false
	}
	creator := p.creator
	header := creator.fillPacketHeader(p.encryptionLevel, p.packetNumberLength)
	p.packetNumber = header.packetNumber
	if p.delegate != nil {
		p.fate = p.delegate.getSerializedPacketFate(p.encryptionLevel)
	}
	if allowPadding {
		p.maybeAddPadding()
	}
	level := p.encryptionLevel
	if creator.framer.encrypter[level] == nil {
		return false
	}
	if p.size == 0 || p.size > len(dst) {
		return false
	}
	plaintext := dst[:p.size]
	length, protected := p.maybeBuildDataPacketWithChaosProtection(&header, plaintext)
	if !protected {
		length = creator.framer.buildDataPacket(&header, p.queuedFrames, plaintext, level)
	}
	if length == 0 {
		return false
	}
	possiblyTruncatedByLength := p.size == p.maxPlaintextSize && len(p.queuedFrames) == 1 && isIETFAckFrame(p.queuedFrames[0].typ)
	if !possiblyTruncatedByLength && length != p.size {
		return false
	}
	encrypted, ok := creator.framer.encryptInPlace(level, p.packetNumber, header.getPacketHeaderSize(), length, dst)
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
	header := p.fillPacketHeader(application, p.packetNumberLength)
	if p.framer.encrypter[application] == nil {
		return serializedPacket{}, false
	}
	length := p.buildPaddedPathChallengePacket(&header, dst[:p.framer.getMaxPlaintextSize(len(dst))], payload)
	if length == 0 {
		return serializedPacket{}, false
	}
	encrypted, ok := p.framer.encryptInPlace(application, header.packetNumber, header.getPacketHeaderSize(), length, dst)
	if !ok {
		return serializedPacket{}, false
	}
	probe := newSerializedPacket(header.packetNumber, header.packetNumberLength, encrypted, false)
	probe.encryptionLevel = application
	probe.transmissionType = notRetransmission
	return probe, true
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
		packet, ok := p.reserializeInitialPacketInCoalescedPacket(c.initialPacket, paddingSize, dst)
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
		return p.retryToken
	}
	return nil
}

func (p *packetCreator) setRetryToken(token []byte) {
	p.retryToken = bytes.Clone(token)
}

func (creator *packetCreator) consumeRetransmittableControlFrame(frame quicFrame) bool {
	p := &creator.packet
	creator.maybeBundleOpportunistically()
	if p.err != nil || p.creator == nil {
		return false
	}
	if creator.hasPendingFrames() {
		if p.addFrame(frame, creator.nextTransmissionType) {
			return true
		}
	}
	if frame.typ != fPing && frame.typ != fConnectionClose && frame.typ != fApplicationClose &&
		p.delegate != nil && !p.delegate.shouldGeneratePacket(hasRetransmittableData, p.now) {
		return false
	}
	return p.addFrame(frame, creator.nextTransmissionType)
}

func (creator *packetCreator) maybeBundleOpportunistically() {
	p := &creator.packet
	if p.delegate == nil || p.delegate.sendingConnectionClose {
		return
	}
	// A nested write may set a different transmission type.
	nextTransmissionType := creator.nextTransmissionType
	p.delegate.maybeBundleOpportunistically(nextTransmissionType, p.now)
	creator.nextTransmissionType = nextTransmissionType
}

// FlushCurrentPacket can continue in the same call while the writer
// accepts another datagram. Do not split coalesced handshake packets or
// borrow the writer's last slot, which belongs to the enclosing flusher.
func (p *packetBuilder) flushStreamPacket() bool {
	conn := p.delegate
	if conn == nil || len(p.queuedFrames) == 0 {
		return false
	}
	level, now := p.encryptionLevel, p.now
	if conn.flusher.batchWriter == nil || conn.getSerializedPacketFate(level) != sendToWriter {
		return false
	}
	if err := p.flushCurrentPacket(conn, now); err != nil {
		p.err = err
		return false
	}
	return conn.startNextPacket(level, now)
}

// A full writer suspends ConsumeData. Remember the fast path for a
// remaining short tail, even after the network sequence yields.
func (creator *packetCreator) consumeData(id uint32, writeLength, offset uint64, fin bool, runFastPath *bool) (uint64, bool) {
	p := &creator.packet
	creator.maybeBundleOpportunistically()
	if p.err != nil || p.creator == nil {
		return 0, false
	}
	if creator.nextTransmissionType == notRetransmission {
		if sendWindow := creator.framer.dataProducer.getFlowControlSendWindowSize(id); writeLength > sendWindow {
			writeLength = sendWindow
			fin = false
		}
	}
	var totalBytesConsumed uint64
	var finConsumed bool
	if !p.hasRoomForStreamFrame(id, offset, writeLength) {
		if !p.flushStreamPacket() {
			return 0, false
		}
	}
	if !fin && writeLength == 0 {
		return 0, false
	}
	*runFastPath = !creator.hasPendingFrames() &&
		(*runFastPath || writeLength-totalBytesConsumed > maxOutgoingPacketSize) &&
		!p.hasSoftMaxPacketLength()
	for !*runFastPath && (p.delegate == nil || p.delegate.shouldGeneratePacket(hasRetransmittableData, p.now)) {
		bytesConsumed, sentFin := p.consumeDataToFillCurrentPacket(id, writeLength-totalBytesConsumed,
			offset+totalBytesConsumed, fin, creator.nextTransmissionType)
		if bytesConsumed == 0 && !sentFin {
			return totalBytesConsumed, false
		}
		totalBytesConsumed += bytesConsumed
		finConsumed = fin && totalBytesConsumed == writeLength
		if totalBytesConsumed == writeLength {
			break
		}
		if !p.flushStreamPacket() {
			break
		}
		*runFastPath = !creator.hasPendingFrames() &&
			writeLength-totalBytesConsumed > maxOutgoingPacketSize &&
			!p.hasSoftMaxPacketLength()
	}
	if *runFastPath {
		return creator.consumeDataFastPath(id, writeLength, offset, fin, totalBytesConsumed)
	}
	return totalBytesConsumed, finConsumed
}

func (creator *packetCreator) consumeDataFastPath(id uint32, writeLength, offset uint64, fin bool, totalBytesConsumed uint64) (uint64, bool) {
	p := &creator.packet
	if p.attemptingToSendUnencryptedStreamData() {
		return totalBytesConsumed, fin && totalBytesConsumed == writeLength
	}
	conn, level, now := p.delegate, p.encryptionLevel, p.now
	for totalBytesConsumed < writeLength && (conn == nil || conn.shouldGeneratePacket(hasRetransmittableData, now)) {
		bytesConsumed := creator.createAndSerializeStreamFrame(id, writeLength, totalBytesConsumed, offset+totalBytesConsumed, fin, creator.nextTransmissionType)
		if bytesConsumed == 0 {
			if p.err == nil {
				p.err = newConnectionCloseFrame(qFailedToSerializePacket, 0, "Failed in CreateAndSerializeStreamFrame.", 0)
			}
			break
		}
		totalBytesConsumed += bytesConsumed
		if totalBytesConsumed == writeLength || conn == nil || !conn.startNextPacket(level, now) {
			break
		}
	}
	return totalBytesConsumed, fin && totalBytesConsumed == writeLength
}

func (creator *packetCreator) generateRemainingCryptoFrames(flusher *scopedPacketFlusher, writeLength, offset, totalBytesConsumed uint64) uint64 {
	p := &creator.packet
	conn, level, now := p.delegate, p.encryptionLevel, p.now
	for totalBytesConsumed < writeLength && (conn == nil || conn.shouldGeneratePacket(hasRetransmittableData, now)) {
		n := p.consumeCryptoDataToFillCurrentPacket(writeLength-totalBytesConsumed, offset+totalBytesConsumed, creator.nextTransmissionType)
		if n == 0 {
			return 0
		}
		totalBytesConsumed += n
		if level != initial || n < writeLength {
			if flusher == nil || !flusher.flushCurrentPacket() {
				break
			}
			if totalBytesConsumed < writeLength && !conn.startNextPacket(level, now) {
				break
			}
		}
	}
	return totalBytesConsumed
}

func (creator *packetCreator) multiPacketChaosProtect(flusher *scopedPacketFlusher, writeLength int, offset uint64) (interval, bool) {
	p := &creator.packet
	if p.encryptionLevel != initial || creator.framer.dataProducer == nil || creator.random == nil || offset != 0 || writeLength == 0 ||
		p.delegate != nil && !p.delegate.shouldGeneratePacket(hasRetransmittableData, p.now) {
		return interval{}, false
	}
	minCryptoFrameSize := getMinCryptoFrameSize(offset+uint64(writeLength)-1, writeLength)
	if p.bytesFree() < 2*minCryptoFrameSize {
		return interval{}, false
	}
	maxCryptoDataLengthFirstPacket := p.bytesFree() - 2*minCryptoFrameSize
	maxPlaintextSize := p.maxPlaintextSize
	if maxPlaintextSize < p.headerSize+minCryptoFrameSize {
		return interval{}, false
	}
	maxCryptoDataLengthOtherPackets := maxPlaintextSize - p.headerSize - minCryptoFrameSize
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
	firstFrameLength := minFirstFrameLength + int(creator.random.insecureRandUint64()%firstFrameLengthRandom)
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
	if !p.addFrame(firstFrame, creator.nextTransmissionType) {
		return interval{}, false
	}
	if !p.addFrame(lastFrame, creator.nextTransmissionType) {
		return interval{}, false
	}
	p.needsFullPadding = true
	if flusher != nil && flusher.flushCurrentPacket() && flusher.conn.startNextPacket(initial, flusher.now) {
		totalBytesConsumed = creator.generateRemainingCryptoFrames(flusher, uint64(writeLength-lastFrameLength), offset, totalBytesConsumed)
		if totalBytesConsumed == 0 {
			return interval{}, false
		}
	}
	// Only the unsent middle is left if the socket or pacing intervened.
	return interval{offset + totalBytesConsumed, lastOffset}, true
}

// At a packet boundary totalBytesConsumed can include a frame from the end
// of the input. Report that length separately for retransmission accounting.
func (creator *packetCreator) consumeCryptoData(flusher *scopedPacketFlusher, substream *cryptoSubstream, writeLength, offset uint64) (totalBytesConsumed, tailLength uint64) {
	p := &creator.packet
	level := p.encryptionLevel
	creator.maybeBundleOpportunistically()
	if p.err != nil || p.creator == nil {
		return 0, 0
	}
	if p.hasPendingRetransmittableFrames() && level != initial {
		if flusher == nil || !flusher.flushCurrentPacket() {
			return 0, 0
		}
		if flusher.packetAtLevel(level) == nil {
			return 0, 0
		}
	}

	// On resumption the end of the ClientHello has already been sent.
	// For retransmissions the pending interval set retains this range.
	if creator.nextTransmissionType == notRetransmission && !substream.middle.empty() {
		start := substream.middle.lo
		consumed := creator.generateRemainingCryptoFrames(flusher, substream.middle.hi, 0, start)
		if consumed <= start {
			return 0, 0
		}
		substream.middle.lo = consumed
		return consumed - start, 0
	}

	if middle, ok := creator.multiPacketChaosProtect(flusher, int(writeLength), offset); ok {
		if middle.empty() {
			return writeLength, 0
		}
		if creator.nextTransmissionType == notRetransmission {
			substream.middle = middle
		}
		return writeLength - middle.length(), offset + writeLength - middle.hi
	}
	totalBytesConsumed = creator.generateRemainingCryptoFrames(flusher, writeLength, offset, totalBytesConsumed)
	if level != initial && flusher != nil {
		flusher.flushCurrentPacket()
	}
	return totalBytesConsumed, 0
}

func (creator *packetCreator) flushAckFrame(frame quicFrame) bool {
	p := &creator.packet
	if frame.ack == nil || frame.ack.packets.empty() {
		return false
	}
	if creator.hasPendingFrames() && p.addFrame(frame, creator.nextTransmissionType) {
		return true
	}
	if p.delegate != nil && !p.delegate.shouldGeneratePacket(noRetransmittableData, p.now) {
		return false
	}
	return p.addFrame(frame, creator.nextTransmissionType)
}

func (creator *packetCreator) setTransmissionType(typ transmissionType) {
	creator.nextTransmissionType = typ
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

// PacketHeaderSize is also used while a packet is queued. Only
// FillPacketHeader at serialization may advance the packet number.
func (p *packetCreator) packetHeaderSize(level encryptionLevel, packetNumberLength uint8) int {
	return getPacketHeaderSize(len(p.serverConnectionID),
		getIncludedConnectionIDLength(p.clientConnectionID, p.getSourceConnectionIDIncluded(level)),
		includeVersionInHeader(level), packetNumberLength,
		p.getRetryTokenLengthLength(level), len(p.getRetryToken(level)), getLengthLength(level))
}

func (p *packetCreator) fillPacketHeader(level encryptionLevel, packetNumberLength uint8) packetHeader {
	header := newPacketHeader()
	header.destinationConnectionID = p.serverConnectionID
	header.destinationConnectionIDIncluded = connectionIDPresent
	header.sourceConnectionID = p.clientConnectionID
	header.sourceConnectionIDIncluded = p.getSourceConnectionIDIncluded(level)
	header.versionFlag = includeVersionInHeader(level)
	p.packetNumber = p.nextSendingPacketNumber()
	header.packetNumber = p.packetNumber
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

func (p *packetBuilder) getSerializedFrameLength(frame quicFrame) int {
	length := p.creator.framer.getSerializedFrameLength(frame, p.bytesFree(), len(p.queuedFrames) == 0, true)
	if length == 0 {
		return 0
	}
	frameBytes := p.packetSize() - p.headerSize + p.expansionOnNewFrame() + length
	minimum := minPlaintextPacketSize(p.packetNumberLength)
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
	if p.delegate == nil || len(p.queuedFrames) == 0 {
		return
	}
	conn, now := p.delegate, p.now
	level := p.encryptionLevel
	if err := p.flushCurrentPacket(conn, now); err != nil {
		p.err = err
		return
	}
	*p, _ = conn.startPacket(level, conn.maxPacketLength())
	p.delegate, p.now = conn, now
}

func (p *packetBuilder) addFrame(frame quicFrame, typ transmissionType) bool {
	if p.err != nil || p.creator == nil {
		return false
	}
	// CreateAndSerializeStreamFrame already owns the whole packet.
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
	if len(p.queuedFrames) == 0 {
		p.size = p.headerSize
	}
	p.size += p.expansionOnNewFrame() + frameLen
	if isRetransmittableFrame(frame.typ) {
		p.retransmittableFrames = append(p.retransmittableFrames, frame.record())
		p.queuedFrames = append(p.queuedFrames, frame)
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
		p.queuedFrames = append(p.queuedFrames, frame)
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
	frameBytes := p.packetSize() - p.headerSize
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
	if len(p.queuedFrames) == 0 || p.queuedFrames[len(p.queuedFrames)-1].typ != fStream {
		return false
	}
	candidate := &p.queuedFrames[len(p.queuedFrames)-1]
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
	p.maxPlaintextSize = p.creator.framer.getMaxPlaintextSize(p.limit)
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
	if len(p.queuedFrames) != 0 {
		if p.needsFullPadding {
			paddingBytes = p.bytesFreeForPadding()
		}
		frame := quicFrame{typ: fPadding, value: uint64(paddingBytes)}
		p.queuedFrames = append(p.queuedFrames, quicFrame{})
		copy(p.queuedFrames[1:], p.queuedFrames[:len(p.queuedFrames)-1])
		p.queuedFrames[0] = frame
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
	p.serverConnectionID = serverConnectionID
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
	if len(p.queuedFrames) != 0 && p.addPaddedSavedFrame(frame, notRetransmission) {
		return true
	}
	if p.delegate != nil && !p.delegate.shouldGeneratePacket(noRetransmittableData, p.now) {
		return false
	}
	return p.addPaddedSavedFrame(frame, notRetransmission)
}

func (p *packetCreator) hasRetryToken() bool { return len(p.retryToken) != 0 }
