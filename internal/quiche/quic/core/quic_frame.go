// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/frames/quic_frame.{cc,h} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"time"
)

// The framer delivers individual frame types to the visitor. Only packet
// assembly and retransmission need the tagged QuicFrame representation.
// Frame declarations follow quiche/quic/core/frames/.

// quic_padding_frame.h
type paddingFrame struct {
	numPaddingBytes int32
}

// quic_ping_frame.h
type pingFrame struct {
	controlFrameID uint32
}

// quic_max_streams_frame.h
type maxStreamsFrame struct {
	controlFrameID uint32
	streamCount    uint32
	unidirectional bool
}

// quic_streams_blocked_frame.h
type streamsBlockedFrame struct {
	controlFrameID uint32
	streamCount    uint32
	unidirectional bool
}

// quic_handshake_done_frame.h
type handshakeDoneFrame struct {
	controlFrameID uint32
}

// quic_window_update_frame.h
type windowUpdateFrame struct {
	controlFrameID uint32
	streamID       uint32
	maxData        uint64
}

// quic_blocked_frame.h
type blockedFrame struct {
	controlFrameID uint32
	streamID       uint32
	offset         uint64
}

// quic_stop_sending_frame.h
type stopSendingFrame struct {
	controlFrameID uint32
	streamID       uint32
	errorCode      RstStreamErrorCode
	ietfErrorCode  uint64
}

func (f stopSendingFrame) error() ResetStreamError {
	return ResetStreamError{f.errorCode, f.ietfErrorCode}
}

// quic_path_challenge_frame.h
type pathChallengeFrame struct {
	controlFrameID uint32
	dataBuffer     pathFrameBuffer
}

// quic_path_response_frame.h
type pathResponseFrame struct {
	controlFrameID uint32
	dataBuffer     pathFrameBuffer
}

// quic_immediate_ack_frame.h
type immediateAckFrame struct{}

// quic_rst_stream_frame.h
type rstStreamFrame struct {
	controlFrameID uint32
	streamID       uint32
	errorCode      RstStreamErrorCode
	ietfErrorCode  uint64
	byteOffset     uint64
}

func (f rstStreamFrame) error() ResetStreamError {
	return ResetStreamError{f.errorCode, f.ietfErrorCode}
}

// quic_retire_connection_id_frame.h
type retireConnectionIDFrame struct {
	controlFrameID uint32
	sequenceNumber uint64
}

// quic_new_token_frame.h
type newTokenFrame struct {
	controlFrameID uint32
	token          []byte
}

// quic_datagram_frame.h. Received data borrows the current packet.
type datagramFrame struct {
	data           []byte
	datagramLength uint16
}

// quic_crypto_frame.h. Only the receive path uses dataBuffer.
type cryptoFrame struct {
	level      encryptionLevel
	dataLength uint16
	dataBuffer []byte
	offset     uint64
}

// quic_new_connection_id_frame.h
type newConnectionIDFrame struct {
	controlFrameID      uint32
	connectionID        connectionID
	sequenceNumber      uint64
	statelessResetToken [16]byte
	retirePriorTo       uint64
}

// quic_ack_frequency_frame.h
type ackFrequencyFrame struct {
	controlFrameID        uint32
	sequenceNumber        uint64
	ackElicitingThreshold uint64
	requestedMaxAckDelay  time.Duration
	reorderingThreshold   uint64
}

// Only the member selected by typ is active. Go has no unions. Keep
// frequent frames and pointers here and allocate otherFrameFields only
// when one of its members is needed. Incoming frames bypass this container.
type quicFrame struct {
	typ               quicFrameType
	paddingFrame      paddingFrame
	pingFrame         pingFrame
	streamFrame       streamFrame
	windowUpdateFrame windowUpdateFrame
	ackFrame          *ackFrame
	cryptoFrame       *cryptoFrame
	*otherFrameFields
}

type otherFrameFields struct {
	maxStreamsFrame         maxStreamsFrame
	streamsBlockedFrame     streamsBlockedFrame
	handshakeDoneFrame      handshakeDoneFrame
	blockedFrame            blockedFrame
	stopSendingFrame        stopSendingFrame
	pathChallengeFrame      pathChallengeFrame
	pathResponseFrame       pathResponseFrame
	rstStreamFrame          *rstStreamFrame
	connectionCloseFrame    *ConnectionError
	newConnectionIDFrame    *newConnectionIDFrame
	retireConnectionIDFrame *retireConnectionIDFrame
	newTokenFrame           *newTokenFrame
	datagramFrame           *datagramFrame
	ackFrequencyFrame       *ackFrequencyFrame
}

// QuicFrame::QuicFrame overloads in frames/quic_frame.cc. The receiver
// type selects the tag and the corresponding field together.
func (f paddingFrame) quicFrame() quicFrame {
	return quicFrame{typ: framePadding, paddingFrame: f}
}

func (f streamFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameStream, streamFrame: f}
}

func (f handshakeDoneFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameHandshakeDone, otherFrameFields: &otherFrameFields{handshakeDoneFrame: f}}
}

func (f cryptoFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameCrypto, cryptoFrame: &f}
}

func (f *ackFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameAck, ackFrame: f}
}

func (f pingFrame) quicFrame() quicFrame {
	return quicFrame{typ: framePing, pingFrame: f}
}

func (f rstStreamFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameRSTStream, otherFrameFields: &otherFrameFields{rstStreamFrame: &f}}
}

func (f *ConnectionError) quicFrame() quicFrame {
	return quicFrame{typ: frameConnectionClose, otherFrameFields: &otherFrameFields{connectionCloseFrame: f}}
}

func (f windowUpdateFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameWindowUpdate, windowUpdateFrame: f}
}

func (f blockedFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameBlocked, otherFrameFields: &otherFrameFields{blockedFrame: f}}
}

func (f newConnectionIDFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameNewConnectionID, otherFrameFields: &otherFrameFields{newConnectionIDFrame: &f}}
}

func (f retireConnectionIDFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameRetireConnectionID, otherFrameFields: &otherFrameFields{retireConnectionIDFrame: &f}}
}

func (f maxStreamsFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameMaxStreams, otherFrameFields: &otherFrameFields{maxStreamsFrame: f}}
}

func (f streamsBlockedFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameStreamsBlocked, otherFrameFields: &otherFrameFields{streamsBlockedFrame: f}}
}

func (f pathResponseFrame) quicFrame() quicFrame {
	return quicFrame{typ: framePathResponse, otherFrameFields: &otherFrameFields{pathResponseFrame: f}}
}

func (f pathChallengeFrame) quicFrame() quicFrame {
	return quicFrame{typ: framePathChallenge, otherFrameFields: &otherFrameFields{pathChallengeFrame: f}}
}

func (f stopSendingFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameStopSending, otherFrameFields: &otherFrameFields{stopSendingFrame: f}}
}

func (f datagramFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameDatagram, otherFrameFields: &otherFrameFields{datagramFrame: &f}}
}

func (f newTokenFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameNewToken, otherFrameFields: &otherFrameFields{newTokenFrame: &f}}
}

func (f ackFrequencyFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameAckFrequency, otherFrameFields: &otherFrameFields{ackFrequencyFrame: &f}}
}

func (immediateAckFrame) quicFrame() quicFrame {
	return quicFrame{typ: frameImmediateAck}
}

func getControlFrameID(frame *quicFrame) uint32 {
	switch frame.typ {
	case frameRSTStream:
		return frame.rstStreamFrame.controlFrameID
	case frameWindowUpdate:
		return frame.windowUpdateFrame.controlFrameID
	case frameBlocked:
		return frame.blockedFrame.controlFrameID
	case frameStreamsBlocked:
		return frame.streamsBlockedFrame.controlFrameID
	case frameMaxStreams:
		return frame.maxStreamsFrame.controlFrameID
	case framePing:
		return frame.pingFrame.controlFrameID
	case frameStopSending:
		return frame.stopSendingFrame.controlFrameID
	case frameNewConnectionID:
		return frame.newConnectionIDFrame.controlFrameID
	case frameRetireConnectionID:
		return frame.retireConnectionIDFrame.controlFrameID
	case frameHandshakeDone:
		return frame.handshakeDoneFrame.controlFrameID
	case frameAckFrequency:
		return frame.ackFrequencyFrame.controlFrameID
	case frameNewToken:
		return frame.newTokenFrame.controlFrameID
	default:
		return 0
	}
}

func setControlFrameID(id uint32, frame *quicFrame) {
	switch frame.typ {
	case frameRSTStream:
		frame.rstStreamFrame.controlFrameID = id
	case frameWindowUpdate:
		frame.windowUpdateFrame.controlFrameID = id
	case frameBlocked:
		frame.blockedFrame.controlFrameID = id
	case framePing:
		frame.pingFrame.controlFrameID = id
	case frameStreamsBlocked:
		frame.streamsBlockedFrame.controlFrameID = id
	case frameMaxStreams:
		frame.maxStreamsFrame.controlFrameID = id
	case frameStopSending:
		frame.stopSendingFrame.controlFrameID = id
	case frameNewConnectionID:
		frame.newConnectionIDFrame.controlFrameID = id
	case frameRetireConnectionID:
		frame.retireConnectionIDFrame.controlFrameID = id
	case frameHandshakeDone:
		frame.handshakeDoneFrame.controlFrameID = id
	case frameAckFrequency:
		frame.ackFrequencyFrame.controlFrameID = id
	case frameNewToken:
		frame.newTokenFrame.controlFrameID = id
	}
}

// The manager retains its frame until acknowledgment. Give each packet
// its own control ID and any separately owned data.
func copyRetransmittableControlFrame(frame quicFrame) quicFrame {
	switch frame.typ {
	case frameRSTStream:
		return frame.rstStreamFrame.quicFrame()
	case frameWindowUpdate:
		return frame.windowUpdateFrame.quicFrame()
	case frameBlocked:
		return frame.blockedFrame.quicFrame()
	case framePing:
		return frame.pingFrame.quicFrame()
	case frameStopSending:
		return frame.stopSendingFrame.quicFrame()
	case frameNewConnectionID:
		return frame.newConnectionIDFrame.quicFrame()
	case frameRetireConnectionID:
		return frame.retireConnectionIDFrame.quicFrame()
	case frameStreamsBlocked:
		return frame.streamsBlockedFrame.quicFrame()
	case frameMaxStreams:
		return frame.maxStreamsFrame.quicFrame()
	case frameHandshakeDone:
		return frame.handshakeDoneFrame.quicFrame()
	case frameAckFrequency:
		return frame.ackFrequencyFrame.quicFrame()
	case frameNewToken:
		token := *frame.newTokenFrame
		token.token = bytes.Clone(token.token)
		return token.quicFrame()
	default:
		return pingFrame{}.quicFrame()
	}
}

func copyQuicFrame(frame quicFrame) quicFrame {
	switch frame.typ {
	case framePadding:
		return frame.paddingFrame.quicFrame()
	case frameRSTStream:
		return frame.rstStreamFrame.quicFrame()
	case frameConnectionClose:
		closeFrame := *frame.connectionCloseFrame
		return closeFrame.quicFrame()
	case frameWindowUpdate:
		return frame.windowUpdateFrame.quicFrame()
	case frameBlocked:
		return frame.blockedFrame.quicFrame()
	case framePing:
		return frame.pingFrame.quicFrame()
	case frameCrypto:
		return frame.cryptoFrame.quicFrame()
	case frameStream:
		return frame.streamFrame.quicFrame()
	case frameAck:
		ack := *frame.ackFrame
		ack.packets = append(packetNumberQueue(nil), ack.packets...)
		if ack.ecnCounters != nil {
			c := *ack.ecnCounters
			ack.ecnCounters = &c
		}
		return ack.quicFrame()
	case frameNewConnectionID:
		return frame.newConnectionIDFrame.quicFrame()
	case frameMaxStreams:
		return frame.maxStreamsFrame.quicFrame()
	case frameStreamsBlocked:
		return frame.streamsBlockedFrame.quicFrame()
	case framePathResponse:
		return frame.pathResponseFrame.quicFrame()
	case framePathChallenge:
		return frame.pathChallengeFrame.quicFrame()
	case frameStopSending:
		return frame.stopSendingFrame.quicFrame()
	case frameDatagram:
		datagram := *frame.datagramFrame
		datagram.data = bytes.Clone(datagram.data)
		return datagram.quicFrame()
	case frameNewToken:
		token := *frame.newTokenFrame
		token.token = bytes.Clone(token.token)
		return token.quicFrame()
	case frameRetireConnectionID:
		return frame.retireConnectionIDFrame.quicFrame()
	case frameHandshakeDone:
		return frame.handshakeDoneFrame.quicFrame()
	case frameAckFrequency:
		return frame.ackFrequencyFrame.quicFrame()
	case frameImmediateAck:
		return immediateAckFrame{}.quicFrame()
	default:
		return pingFrame{}.quicFrame()
	}
}

func copyQuicFrames(frames []quicFrame) []quicFrame {
	copied := make([]quicFrame, 0, len(frames))
	for _, frame := range frames {
		copied = append(copied, copyQuicFrame(frame))
	}
	return copied
}
