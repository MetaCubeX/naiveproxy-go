// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5.

package core

func delta(a, b uint64) uint64 {
	if a < b {
		return b - a
	}
	return a - b
}

func closestTo(target, a, b uint64) uint64 {
	if delta(target, a) < delta(target, b) {
		return a
	}
	return b
}

func packetNumberLengthToOnWireValue(packetNumberLength uint8) byte {
	return packetNumberLength - 1
}

func longHeaderTypeToOnWireValue(typ quicLongHeaderType, version parsedQuicVersion) byte {
	switch typ {
	case initialPacket:
		if version.usesV2PacketTypes() {
			return 1 << 4
		}
		return 0
	case zeroRTTProtected:
		if version.usesV2PacketTypes() {
			return 2 << 4
		}
		return 1 << 4
	case handshakePacket:
		if version.usesV2PacketTypes() {
			return 3 << 4
		}
		return 2 << 4
	case retryPacket:
		if version.usesV2PacketTypes() {
			return 0
		}
		return 3 << 4
	case versionNegotiation:
		return 0xf0
	default:
		return 0xff
	}
}

func getLongHeaderType(first byte, version parsedQuicVersion) quicLongHeaderType {
	switch (first & 0x30) >> 4 {
	case 0:
		if version.usesV2PacketTypes() {
			return retryPacket
		}
		return initialPacket
	case 1:
		if version.usesV2PacketTypes() {
			return initialPacket
		}
		return zeroRTTProtected
	case 2:
		if version.usesV2PacketTypes() {
			return zeroRTTProtected
		}
		return handshakePacket
	case 3:
		if version.usesV2PacketTypes() {
			return handshakePacket
		}
		return retryPacket
	default:
		return invalidPacketType
	}
}

func getLongHeaderPacketNumberLength(first byte) uint8 {
	return (first & 3) + 1
}

// quic_framer.cc GetPacketNumberSpace and GetEncryptionLevel dispatch on
// header.form. Only the IETF short and long forms reach this framer.
func (header *packetHeader) getPacketNumberSpace() packetNumberSpace {
	switch header.form {
	case googleQuicQ043Packet:
		break
	case ietfShortHeaderPacket:
		return applicationData
	case ietfLongHeaderPacket:
		switch header.longPacketType {
		case initialPacket:
			return initialData
		case handshakePacket:
			return handshakeData
		case zeroRTTProtected:
			return applicationData
		case versionNegotiation, retryPacket, invalidPacketType:
			break
		}
	}
	return spaceCount
}

func (header *packetHeader) getEncryptionLevel() encryptionLevel {
	switch header.form {
	case googleQuicQ043Packet:
		break
	case ietfShortHeaderPacket:
		return application
	case ietfLongHeaderPacket:
		switch header.longPacketType {
		case initialPacket:
			return initial
		case handshakePacket:
			return handshake
		case zeroRTTProtected:
			return earlyData
		case versionNegotiation, retryPacket, invalidPacketType:
			break
		}
	}
	return levelCount
}

func isValidPacketNumberLength(length uint8) bool {
	return length == 1 || length == 2 || length == 4 || length == 6 || length == 8
}

func isValidFullPacketNumber(pn uint64, version parsedQuicVersion) bool {
	return pn > 0 || version.isIETFQuic()
}

// This client always uses the length-prefixed IETF format for long headers.
func appendIETFConnectionIDs(versionFlag bool, destinationConnectionID, sourceConnectionID connectionID, writer *dataWriter) bool {
	if !versionFlag {
		return writer.writeConnectionID(destinationConnectionID)
	}
	return writer.writeLengthPrefixedConnectionID(destinationConnectionID) &&
		writer.writeLengthPrefixedConnectionID(sourceConnectionID)
}

func getIETFPacketHeaderFormat(typeByte byte) packetHeaderFormat {
	if typeByte&flagLongHeader != 0 {
		return ietfLongHeaderPacket
	}
	return ietfShortHeaderPacket
}

func (q *quicFramer) writeIETFLongHeaderLength(h *packetHeader, w *dataWriter, offset int, level encryptionLevel) bool {
	if !q.version.isIETFQuic() || !h.versionFlag || offset == 0 {
		return true
	}
	if offset < 0 || w.Length() < offset || w.Length()-offset < defaultLongHeaderLengthLength {
		q.detailedError = "Invalid length_field_offset."
		return false
	}
	n := w.Length() - offset - defaultLongHeaderLengthLength
	n = q.getCiphertextSize(level, n)
	lengthWriter := newWriter(w.Data()[offset:])
	if !lengthWriter.WriteVarInt62WithForcedLength(uint64(n), defaultLongHeaderLengthLength) {
		q.detailedError = "Failed to overwrite long header length."
		return false
	}
	return true
}

// BuildDataPacket writes an unprotected header and plaintext frames.
func (q *quicFramer) buildDataPacket(h *packetHeader, frames []quicFrame, dst []byte, level encryptionLevel) int {
	w := newWriter(dst)
	lengthOffset, ok := q.appendIETFPacketHeader(h, &w)
	if !ok {
		return 0
	}
	if q.appendIETFFrames(frames, &w) == 0 {
		return 0
	}
	if !q.writeIETFLongHeaderLength(h, &w, lengthOffset, level) {
		return 0
	}
	return w.Length()
}

func (q *quicFramer) processVersionNegotiationPacket(reader *dataReader, header *packetHeader) bool {
	packet := versionNegotiationPacket{connectionID: header.getServerConnectionIDAsRecipient()}
	// The first version is mandatory, including for an empty payload.
	for first := true; first || !reader.IsDoneReading(); first = false {
		var versionLabel uint32
		if !processVersionLabel(reader, &versionLabel) {
			q.detailedError = "Unable to read supported version in negotiation."
			return q.raiseError(qInvalidVersionNegotiationPacket)
		}
		parsedVersion := parseQuicVersionLabel(versionLabel)
		if parsedVersion != versionUnsupported {
			packet.versions = append(packet.versions, parsedVersion)
		}
	}
	q.visitor.onVersionNegotiationPacket(packet)
	return true
}

func (q *quicFramer) processRetryPacket(reader *dataReader, header *packetHeader) bool {
	if q.dropIncomingRetryPackets {
		return true
	}
	bytesRemaining := reader.BytesRemaining()
	if bytesRemaining <= retryIntegrityTagLength {
		q.detailedError = "Retry packet too short to parse integrity tag."
		return false
	}
	retryTokenLength := bytesRemaining - retryIntegrityTagLength
	var retryToken []byte
	if !reader.ReadStringPiece(&retryToken, uint64(retryTokenLength)) {
		q.detailedError = "Failed to read retry token."
		return false
	}
	retryWithoutTag := reader.PreviouslyReadPayload()
	integrityTag := reader.ReadRemainingPayload()
	q.visitor.onRetryPacket(header.sourceConnectionID, retryToken, integrityTag, retryWithoutTag)
	return true
}

func (q *quicFramer) maybeProcessCoalescedPacket(encryptedReader *dataReader, remainingBytesLength uint64, header *packetHeader) {
	if header.remainingPacketLength >= remainingBytesLength {
		return
	}
	remainingData := encryptedReader.PeekRemainingPayload()
	coalescedData := remainingData[header.remainingPacketLength:remainingBytesLength]
	coalescedReader := newReader(coalescedData)
	var coalescedHeader packetHeader
	if !q.processIETFPacketHeader(&coalescedReader, &coalescedHeader) {
		return
	}
	if coalescedHeader.destinationConnectionID !=
		header.destinationConnectionID {
		return
	}
	q.visitor.onCoalescedPacket(coalescedData)
}

func (q *quicFramer) maybeProcessIETFLength(encryptedReader *dataReader, header *packetHeader) bool {
	if !header.version.isIETFQuic() || header.form != ietfLongHeaderPacket ||
		(header.longPacketType != initialPacket && header.longPacketType != handshakePacket && header.longPacketType != zeroRTTProtected) {
		return true
	}
	header.lengthLength = uint8(encryptedReader.PeekVarInt62Length())
	if !encryptedReader.ReadVarInt62(&header.remainingPacketLength) {
		q.detailedError = "Unable to read long header payload length."
		return q.raiseError(qInvalidPacketHeader)
	}
	remainingBytesLength := uint64(encryptedReader.BytesRemaining())
	if header.remainingPacketLength > remainingBytesLength {
		q.detailedError = "Long header payload length longer than packet."
		return q.raiseError(qInvalidPacketHeader)
	}
	q.maybeProcessCoalescedPacket(encryptedReader, remainingBytesLength, header)
	if !encryptedReader.TruncateRemaining(int(header.remainingPacketLength)) {
		q.detailedError = "Length TruncateRemaining failed."
		return q.raiseError(qInvalidPacketHeader)
	}
	return true
}

func (q *quicFramer) appendIETFHeaderTypeByte(h *packetHeader, w *dataWriter) bool {
	var first byte
	if h.versionFlag {
		first = flagLongHeader | flagFixedBit | longHeaderTypeToOnWireValue(h.longPacketType, q.version) | packetNumberLengthToOnWireValue(h.packetNumberLength)
	} else {
		first = flagFixedBit
		if q.currentKeyPhaseBit {
			first |= flagKeyPhaseBit
		}
		if h.spinBit {
			first |= flagSpinBit
		}
		first |= packetNumberLengthToOnWireValue(h.packetNumberLength)
	}
	return w.WriteUInt8(first)
}

func (q *quicFramer) appendIETFPacketHeader(h *packetHeader, w *dataWriter) (lengthOffset int, ok bool) {
	if !q.appendIETFHeaderTypeByte(h, w) {
		return 0, false
	}
	if h.versionFlag {
		label, err := createQuicVersionLabel(q.version, nil)
		if err != nil || !w.WriteUInt32(label) {
			return 0, false
		}
	}
	var destination, source connectionID
	if h.destinationConnectionIDIncluded != connectionIDAbsent {
		destination = h.destinationConnectionID
	}
	if h.sourceConnectionIDIncluded != connectionIDAbsent {
		source = h.sourceConnectionID
	}
	if !appendIETFConnectionIDs(h.versionFlag, destination, source, w) {
		return 0, false
	}
	if h.versionFlag {
		if h.longPacketType == initialPacket {
			if !w.WriteVarInt62WithForcedLength(uint64(len(h.retryToken)), int(h.retryTokenLengthLength)) {
				return 0, false
			}
			if len(h.retryToken) != 0 && !w.WriteBytes(h.retryToken) {
				return 0, false
			}
		}
		lengthOffset = w.Length()
		w.WriteVarInt62(256)
	}
	if !appendPacketNumber(h.packetNumberLength, h.packetNumber, w) {
		return 0, false
	}
	q.lastWrittenPacketNumberLength = int(h.packetNumberLength)
	return lengthOffset, true
}

// QUICHE compares all three packet-number epochs. In particular equality
// with the midpoint is resolved in favour of the second argument.
func calculatePacketNumberFromWire(n int, base, number uint64) uint64 {
	if base == noPacketNumber {
		return number
	}
	epochDelta := uint64(1) << (8 * n)
	nextPacketNumber := base + 1
	epoch := base &^ (epochDelta - 1)
	prevEpoch, nextEpoch := epoch-epochDelta, epoch+epochDelta
	return closestTo(nextPacketNumber, epoch+number, closestTo(nextPacketNumber, prevEpoch+number, nextEpoch+number))
}

func getMinPacketNumberLength(packetNumber uint64) uint8 {
	if packetNumber < 1<<8 {
		return 1
	} else if packetNumber < 1<<16 {
		return 2
	} else if packetNumber < 1<<32 {
		return 4
	} else {
		return 6
	}
}

func processVersionLabel(reader *dataReader, versionLabel *uint32) bool {
	return reader.ReadUInt32(versionLabel)
}

func (q *quicFramer) validateReceivedConnectionIDs(header *packetHeader) bool {
	// The framer validates against its active version even when the long
	// header advertises a different version or a reserved label.
	skipServerConnectionIDValidation := header.form == ietfShortHeaderPacket
	if !skipServerConnectionIDValidation &&
		!isConnectionIDValidForVersion(header.getServerConnectionIDAsRecipient(), q.version) {
		q.detailedError = "Received server connection ID with invalid length."
		return false
	}
	if q.version.isIETFQuic() &&
		!isConnectionIDValidForVersion(header.getClientConnectionIDAsRecipient(), q.version) {
		q.detailedError = "Received client connection ID with invalid length."
		return false
	}
	return true
}

func (q *quicFramer) processIETFPacketHeader(reader *dataReader, header *packetHeader) bool {
	*header = newPacketHeader()
	var destinationConnectionID, sourceConnectionID []byte
	expectedDestinationConnectionIDLength := q.expectedClientConnectionIDLength
	detailedError := parsePublicHeader(reader, expectedDestinationConnectionIDLength,
		header, &destinationConnectionID, &sourceConnectionID)
	if detailedError != "" {
		q.detailedError = detailedError
		return false
	}
	header.destinationConnectionID = connectionID(destinationConnectionID)
	header.sourceConnectionID = connectionID(sourceConnectionID)
	header.destinationConnectionIDIncluded = connectionIDPresent
	if header.versionFlag {
		header.sourceConnectionIDIncluded = connectionIDPresent
	} else {
		header.sourceConnectionIDIncluded = connectionIDAbsent
	}
	if !q.validateReceivedConnectionIDs(header) {
		return false
	}
	if header.versionFlag && header.longPacketType != versionNegotiation &&
		header.typeByte&flagFixedBit == 0 {
		q.detailedError = "Fixed bit is 0 in long header."
		return false
	}
	if !header.versionFlag && header.typeByte&flagFixedBit == 0 {
		q.detailedError = "Fixed bit is 0 in short header."
		return false
	}
	if !header.versionFlag {
		header.spinBit = header.typeByte&flagSpinBit != 0
		return true
	}
	if header.longPacketType == retryPacket {
		return true
	}
	if header.version.isKnown() && !header.version.isIETFQuic() {
		header.packetNumberLength = getLongHeaderPacketNumberLength(header.typeByte)
	}
	return true
}

func processAndCalculatePacketNumber(r *dataReader, n int, base uint64, number *uint64) bool {
	var wire uint64
	if !r.ReadBytesToUInt64(n, &wire) {
		return false
	}
	*number = calculatePacketNumberFromWire(n, base, wire)
	return true
}

func (q *quicFramer) encryptInPlace(level encryptionLevel, packetNumber uint64, adLen, totalLen int, dst []byte) ([]byte, bool) {
	c := q.encrypter[level]
	if c == nil || adLen < 0 || adLen > totalLen || totalLen > len(dst) {
		q.raiseError(qEncryptionFailure)
		return nil, false
	}
	ciphertext, ok := c.encryptPacket(packetNumber, dst[:adLen], dst[adLen:totalLen], dst[adLen:])
	if !ok {
		q.raiseError(qEncryptionFailure)
		return nil, false
	}
	packet := dst[:adLen+len(ciphertext)]
	if q.version.isIETFQuic() && !q.applyHeaderProtection(level, packet, adLen) {
		q.raiseError(qEncryptionFailure)
		return nil, false
	}
	return packet, true
}

const hpSampleLen = 16

func isLongHeader(typeByte byte) bool {
	return typeByte&flagLongHeader != 0
}

func (q *quicFramer) applyHeaderProtection(level encryptionLevel, data []byte, adLen int) bool {
	bufferReader := newReader(data)
	bufferWriter := newWriter(data)
	if adLen < q.lastWrittenPacketNumberLength || adLen > len(data) {
		return false
	}
	pnOffset := adLen - q.lastWrittenPacketNumberLength
	sampleReader := newReader(data)
	var sample []byte
	if !sampleReader.Seek(pnOffset+4) || !sampleReader.ReadStringPiece(&sample, hpSampleLen) {
		return false
	}
	c := q.encrypter[level]
	if c == nil {
		return false
	}
	mask, ok := c.generateHeaderProtectionMask(sample)
	if !ok {
		return false
	}
	maskReader := newReader(mask[:])
	bitmask := byte(0x1f)
	var typeByte uint8
	if !bufferReader.ReadUInt8(&typeByte) {
		return false
	}
	if isLongHeader(typeByte) {
		bitmask = 0x0f
		if getLongHeaderType(typeByte, q.version) == invalidPacketType {
			return false
		}
	}
	var maskByte uint8
	if !maskReader.ReadUInt8(&maskByte) || !bufferWriter.WriteUInt8(typeByte^(maskByte&bitmask)) {
		return false
	}
	if !bufferWriter.Seek(pnOffset-1) || !bufferReader.Seek(pnOffset-1) {
		return false
	}
	for i := 0; i < q.lastWrittenPacketNumberLength; i++ {
		var bufferByte, pnMaskByte uint8
		if !maskReader.ReadUInt8(&pnMaskByte) || !bufferReader.ReadUInt8(&bufferByte) || !bufferWriter.WriteUInt8(bufferByte^pnMaskByte) {
			return false
		}
	}
	return true
}

// Associated data is unmasked in separate storage. A queued packet can be
// retried with a new decrypter without undoing any changes to the ciphertext.
func removeHeaderProtection(r *dataReader, h *packetHeader, base uint64, c *quicCrypter, fullPacketNumber *uint64, scratch []byte) ([]byte, bool) {
	sampleReader := newReader(r.PeekRemainingPayload())
	var pn []byte
	if c == nil || !sampleReader.ReadStringPiece(&pn, 4) {
		return nil, false
	}
	mask, ok := c.readHeaderProtectionMask(&sampleReader)
	if !ok {
		return nil, false
	}
	maskReader := newReader(mask[:])
	bitmask := byte(0x1f)
	if isLongHeader(h.typeByte) {
		bitmask = 0x0f
	}
	var maskByte uint8
	if !maskReader.ReadUInt8(&maskByte) {
		return nil, false
	}
	h.typeByte ^= maskByte & bitmask
	h.packetNumberLength = (h.typeByte & 3) + 1
	var pnBuffer [4]byte
	pnWriter := newWriter(pnBuffer[:])
	for i := uint8(0); i < h.packetNumberLength; i++ {
		var protectedByte, pnMaskByte uint8
		if !maskReader.ReadUInt8(&pnMaskByte) || !r.ReadUInt8(&protectedByte) || !pnWriter.WriteUInt8(protectedByte^pnMaskByte) {
			return nil, false
		}
	}
	pnReader := newReader(pnWriter.Data())
	if !processAndCalculatePacketNumber(&pnReader, int(h.packetNumberLength), base, fullPacketNumber) {
		return nil, false
	}
	adLen := h.getPacketHeaderSize()
	if adLen != r.Pos() || adLen > len(scratch) {
		return nil, false
	}
	ad := scratch[:adLen]
	copy(ad, r.PreviouslyReadPayload())
	adWriter := newWriter(ad)
	if !adWriter.WriteUInt8(h.typeByte) {
		return nil, false
	}
	if !adWriter.Seek(adWriter.Remaining()-int(h.packetNumberLength)) || !adWriter.WriteBytes(pnWriter.Data()) {
		return nil, false
	}
	return ad, true
}

func (q *quicFramer) getCiphertextSize(level encryptionLevel, plaintextSize int) int {
	if q.encrypter[level] == nil {
		return plaintextSize
	}
	return q.encrypter[level].ciphertextSize(plaintextSize)
}

func (q *quicFramer) getMaxPlaintextSize(ciphertextSize int) int {
	minPlaintextSize := ciphertextSize
	for level := initial; level < levelCount; level++ {
		if c := q.encrypter[level]; c != nil {
			size := c.maxPlaintextSize(ciphertextSize)
			if size < minPlaintextSize {
				minPlaintextSize = size
			}
		}
	}
	return minPlaintextSize
}

func appendPacketNumber(n uint8, number uint64, w *dataWriter) bool {
	if !isValidPacketNumberLength(n) {
		return false
	}
	return w.WriteBytesToUInt64(int(n), number)
}

func isVersionNegotiation(header *packetHeader) bool {
	return header.form == ietfLongHeaderPacket && header.longPacketType == versionNegotiation
}

const proxVersionLabel uint32 = 0x50524f58

func packetIsIETFQUIC(reader *dataReader, parsedVersion parsedQuicVersion, versionLabel uint32, firstByte byte) bool {
	if parsedVersion.isKnown() {
		return parsedVersion.isIETFQuic()
	}
	if quicVersionLabelUses4BitConnectionIDLength(versionLabel) {
		return false
	}
	if reader.IsDoneReading() {
		return true
	}
	connectionIDLengthByte := reader.PeekByte()
	if firstByte == 0xc0 && connectionIDLengthByte&0x0f == 0 && connectionIDLengthByte >= 0x50 && versionLabel == 0xcabadaba {
		return false
	}
	if connectionIDLengthByte&0x0f == 0 && connectionIDLengthByte >= 0x20 && versionLabel == proxVersionLabel {
		return false
	}
	return true
}

const (
	connectionIDLengthAdjustment      = 3
	destinationConnectionIDLengthMask = 0xf0
	sourceConnectionIDLengthMask      = 0x0f
)

func parseLongHeaderConnectionIDs(r *dataReader, hasLengthPrefix bool, versionLabel uint32, destination, source *[]byte) string {
	if hasLengthPrefix {
		if !r.ReadStringPiece8(destination) {
			return "Unable to read destination connection ID."
		}
		if !r.ReadStringPiece8(source) {
			if versionLabel == proxVersionLabel {
				return ""
			}
			return "Unable to read source connection ID."
		}
	} else {
		var lengths uint8
		if !r.ReadUInt8(&lengths) {
			return "Unable to read connection ID lengths."
		}
		dcil := (lengths & destinationConnectionIDLengthMask) >> 4
		if dcil != 0 {
			dcil += connectionIDLengthAdjustment
		}
		scil := lengths & sourceConnectionIDLengthMask
		if scil != 0 {
			scil += connectionIDLengthAdjustment
		}
		if !r.ReadStringPiece(destination, uint64(dcil)) {
			return "Unable to read destination connection ID."
		}
		if !r.ReadStringPiece(source, uint64(scil)) {
			return "Unable to read source connection ID."
		}
	}
	return ""
}

// Only the IETF path is used. Connection IDs and token borrow the packet
// bytes until ProcessIetfPacketHeader has accepted the public header.
func parsePublicHeader(r *dataReader, expectedLength uint8, h *packetHeader, destination, source *[]byte) string {
	h.versionFlag = false
	var versionLabel uint32
	h.version = versionUnsupported
	*source = nil
	h.longPacketType = invalidPacketType
	h.retryTokenLengthLength = 0
	h.retryToken = nil
	if !r.ReadUInt8(&h.typeByte) {
		return "Unable to read first byte."
	}
	h.form = getIETFPacketHeaderFormat(h.typeByte)
	if h.form == ietfShortHeaderPacket {
		if !r.ReadStringPiece(destination, uint64(expectedLength)) {
			return "Unable to read destination connection ID."
		}
		return ""
	}
	h.versionFlag = true
	if !processVersionLabel(r, &versionLabel) {
		return "Unable to read protocol version."
	}
	if versionLabel == 0 {
		h.longPacketType = versionNegotiation
	}
	h.version = parseQuicVersionLabel(versionLabel)
	hasLengthPrefix := packetIsIETFQUIC(r, h.version, versionLabel, h.typeByte)
	if detail := parseLongHeaderConnectionIDs(r, hasLengthPrefix, versionLabel, destination, source); detail != "" {
		return detail
	}
	if !h.version.isKnown() {
		return ""
	}
	h.longPacketType = getLongHeaderType(h.typeByte, h.version)
	switch h.longPacketType {
	case invalidPacketType:
		return "Unable to parse long packet type."
	case initialPacket:
		if !h.version.isIETFQuic() {
			return ""
		}
	default:
		return ""
	}
	h.retryTokenLengthLength = uint8(r.PeekVarInt62Length())
	var tokenLength uint64
	if !r.ReadVarInt62(&tokenLength) {
		h.retryTokenLengthLength = 0
		return "Unable to read retry token length."
	}
	if !r.ReadStringPiece(&h.retryToken, tokenLength) {
		return "Unable to read retry token."
	}
	return ""
}
