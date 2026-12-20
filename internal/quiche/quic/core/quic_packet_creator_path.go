// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_packet_creator.cc in NaiveProxy v154.0.8037.49-5.

package core

func (p *packetCreator) serializePathResponseConnectivityProbingPacket(dst []byte, payloads [][]byte, padded bool) (serializedPacket, bool) {
	p.packet.removeSoftMaxPacketLength()
	h := p.fillPacketHeader(application, p.packetNumberLength)
	p.assignPacketNumber(&h)
	length := p.buildPathResponsePacket(&h, dst[:p.framer.getMaxPlaintextSize(len(dst))], payloads, padded)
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

func (p *packetCreator) buildPathResponsePacket(h *packetHeader, dst []byte, payloads [][]byte, padded bool) int {
	if len(payloads) == 0 {
		return 0
	}
	frames := make([]quicFrame, 0, len(payloads)+1)
	for _, payload := range payloads {
		frames = append(frames, quicFrame{typ: fPathResponse, data: payload})
	}
	if padded {
		frames = append(frames, quicFrame{typ: fPadding, value: ^uint64(0)})
	}
	return p.framer.buildDataPacket(h, frames, dst, application)
}
