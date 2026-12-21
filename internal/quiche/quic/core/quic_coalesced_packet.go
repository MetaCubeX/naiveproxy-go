// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_coalesced_packet.cc in NaiveProxy v154.0.8037.49-5.

package core

import "bytes"

// Each connected socket has one path, fixed ECN and a fixed flow label.
// A datagram can contain one packet per encryption level. An Initial must
// retain its frame list so that it can absorb padding at flush time.
type coalescedPacket struct {
	length, limit     uint16
	encryptedBuffers  [levelCount][]byte
	transmissionTypes [levelCount]transmissionType
	initialPacket     *serializedPacket
}

func (c *coalescedPacket) maybeCoalescePacket(packet *serializedPacket, currentMaxPacketLength uint16) bool {
	encrypted := packet.encryptedBuffer
	if len(encrypted) == 0 {
		return true
	}
	level := packet.encryptionLevel
	if !encryptionLevelIsValid(level) {
		return false
	}
	// A connected UDP socket fixes both addresses, ECN and the flow label.
	if c.length == 0 {
		c.limit = currentMaxPacketLength
	} else {
		if c.limit > currentMaxPacketLength {
			return false
		}
		if c.limit < currentMaxPacketLength {
			c.limit = currentMaxPacketLength
		}
		if c.containsPacketOfEncryptionLevel(level) {
			return false
		}
	}
	// Promote before adding two QuicPacketLength values, as C++ does.
	if int(c.length)+len(encrypted) > int(c.limit) {
		return false
	}
	c.length += uint16(len(encrypted))
	c.transmissionTypes[level] = packet.transmissionType
	// SetSoftMaxPacketLength runs before changing encryption level.
	if level == initial {
		c.initialPacket = copySerializedPacket(packet)
		return true
	}
	// CopyEncryptedBuffers writes in encryption-level order, which can
	// differ from the order in which the packets occupied the scratch buffer.
	c.encryptedBuffers[level] = bytes.Clone(encrypted)
	return true
}

func (c *coalescedPacket) clear() { *c = coalescedPacket{} }

func (c *coalescedPacket) neuterInitialPacket() {
	if c.initialPacket == nil {
		return
	}
	if int(c.length) < len(c.initialPacket.encryptedBuffer) {
		c.clear()
		return
	}
	c.length -= uint16(len(c.initialPacket.encryptedBuffer))
	if c.length == 0 {
		c.clear()
		return
	}
	c.transmissionTypes[initial] = notRetransmission
	c.initialPacket = nil
}

func (c *coalescedPacket) copyEncryptedBuffers(dst []byte) (int, bool) {
	copied := 0
	for _, packet := range c.encryptedBuffers {
		if len(packet) == 0 {
			continue
		}
		if len(packet) > len(dst) {
			return copied, false
		}
		copied += copy(dst, packet)
		dst = dst[len(packet):]
	}
	return copied, true
}

func (c *coalescedPacket) containsPacketOfEncryptionLevel(level encryptionLevel) bool {
	return len(c.encryptedBuffers[level]) != 0 || level == initial && c.initialPacket != nil
}

func (c *coalescedPacket) transmissionTypeOfPacket(level encryptionLevel) transmissionType {
	if !c.containsPacketOfEncryptionLevel(level) {
		return notRetransmission
	}
	return c.transmissionTypes[level]
}
