// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/frames/quic_frame.{cc,h} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"time"
)

// quicFrame uses inline fields for stream and generic control frames.
// Received STREAM, CRYPTO and DATAGRAM data borrow the packet until the visitor
// returns. NEW_TOKEN, PATH_CHALLENGE and PATH_RESPONSE own their data.
// Outgoing STREAM and CRYPTO frames carry an offset and length until
// the framer asks the session to write their bytes into the packet.
// offset also holds window limits and final offsets. value
// holds an application error, a sequence number or a padding length.
// MAX_STREAMS and STREAMS_BLOCKED retain the direction in the wire type.
type quicFrame struct {
	typ             uint64
	id, streamCount uint32
	offset, value   uint64
	fin             bool
	level           encryptionLevel
	dataLength      uint16
	resetCode       resetErrorCode
	data            []byte
	ack             *ackFrame
	close           *ConnectionError
	newID           *newConnectionIDFrame
	frequency       *ackFrequencyFrame
	controlID       uint32
}

// frames/quic_new_connection_id_frame.h. The enclosing quicFrame carries
// control_frame_id for the frame types that the client can send.
type newConnectionIDFrame struct {
	connectionID        connectionID
	sequenceNumber      uint64
	statelessResetToken [16]byte
	retirePriorTo       uint64
}

// frames/quic_ack_frequency_frame.h.
type ackFrequencyFrame struct {
	sequenceNumber        uint64
	ackElicitingThreshold uint64
	requestedMaxAckDelay  time.Duration
	reorderingThreshold   uint64
}

// record retains just the fields needed by the session notifier after a
// successful write. STREAM and CRYPTO data remain in their send buffers.
func (f quicFrame) record() frameRecord {
	return frameRecord{typ: f.typ, id: f.id, offset: f.offset, length: uint64(f.dataLength), controlID: f.controlID, fin: f.fin}
}

// Inline fields and immutable strings copy with the frame. STREAM and
// CRYPTO keep their original payload reference, as in CopyQuicFrame.
func copyQuicFrame(frame quicFrame) quicFrame {
	switch frame.typ {
	case fConnectionClose, fApplicationClose:
		closeFrame := *frame.close
		frame.close = &closeFrame
	case fAck, fAckECN:
		ack := *frame.ack
		ack.packets = append(packetNumberQueue(nil), ack.packets...)
		if ack.ecnCounters != nil {
			c := *ack.ecnCounters
			ack.ecnCounters = &c
		}
		frame.ack = &ack
	case fNewConnectionID:
		cid := *frame.newID
		frame.newID = &cid
	case fPathChallenge, fPathResponse, fNewToken, fExtensionDatagramV99, fExtensionDatagramNoLengthV99:
		frame.data = bytes.Clone(frame.data)
	case fAckFrequency:
		freq := *frame.frequency
		frame.frequency = &freq
	}
	return frame
}

func copyQuicFrames(frames []quicFrame) []quicFrame {
	copied := make([]quicFrame, 0, len(frames))
	for _, frame := range frames {
		copied = append(copied, copyQuicFrame(frame))
	}
	return copied
}

func (f quicFrame) resetStreamError() resetStreamError {
	return resetStreamError{f.resetCode, f.value}
}
