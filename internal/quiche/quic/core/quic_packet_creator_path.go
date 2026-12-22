// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_packet_creator.cc in NaiveProxy v154.0.8037.49-5.

package core

func (p *packetCreator) serializePathChallengeConnectivityProbingPacket(dst []byte, payload pathFrameBuffer) (serializedPacket, bool) {
	p.removeSoftMaxPacketLength()
	if len(dst) < int(p.maxPacketLength) {
		return serializedPacket{}, false
	}
	// This client probes only after application keys are installed.
	header := p.fillPacketHeader(application, p.packet.packetNumberLength)
	if p.framer.encrypter[application] == nil {
		return serializedPacket{}, false
	}
	length := p.buildPaddedPathChallengePacket(&header, dst[:p.maxPlaintextSize], payload)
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

func (p *packetCreator) serializePathResponseConnectivityProbingPacket(dst []byte, payloads []pathFrameBuffer, padded bool) (serializedPacket, bool) {
	p.removeSoftMaxPacketLength()
	if len(dst) < int(p.maxPacketLength) {
		return serializedPacket{}, false
	}
	header := p.fillPacketHeader(application, p.packet.packetNumberLength)
	length := p.buildPathResponsePacket(&header, dst[:p.maxPlaintextSize], payloads, padded)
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

func (p *packetCreator) buildPaddedPathChallengePacket(h *packetHeader, dst []byte, payload pathFrameBuffer) int {
	frames := []quicFrame{pathChallengeFrame{dataBuffer: payload}.quicFrame(), paddingFrame{numPaddingBytes: -1}.quicFrame()}
	return p.framer.buildDataPacket(h, frames, dst, application)
}

func (p *packetCreator) buildPathResponsePacket(h *packetHeader, dst []byte, payloads []pathFrameBuffer, padded bool) int {
	if len(payloads) == 0 {
		return 0
	}
	frames := make([]quicFrame, 0, len(payloads)+1)
	for _, payload := range payloads {
		frames = append(frames, pathResponseFrame{dataBuffer: payload}.quicFrame())
	}
	if padded {
		frames = append(frames, paddingFrame{numPaddingBytes: -1}.quicFrame())
	}
	return p.framer.buildDataPacket(h, frames, dst, application)
}

// The proxy uses a connected socket for each path. ScopedPeerAddressContext
// therefore switches the connection IDs while the socket owns the address.
type scopedPeerAddressContext struct {
	creator               *packetCreator
	oldClientConnectionID connectionID
	oldServerConnectionID connectionID
}

func (p *packetCreator) scopedPeerAddressContext(clientID, serverID connectionID) scopedPeerAddressContext {
	scope := scopedPeerAddressContext{p, p.clientConnectionID, p.serverConnectionID}
	if len(clientID) != len(scope.oldClientConnectionID) || len(serverID) != len(scope.oldServerConnectionID) {
		p.flushCurrentPacket()
	}
	p.clientConnectionID = clientID
	p.setServerConnectionID(serverID)
	return scope
}

func (scope scopedPeerAddressContext) restore() {
	scope.creator.clientConnectionID = scope.oldClientConnectionID
	scope.creator.setServerConnectionID(scope.oldServerConnectionID)
}
