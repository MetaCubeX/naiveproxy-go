// Copyright (c) 2018 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/uber_quic_stream_id_manager.cc in NaiveProxy v154.0.8037.49-5.

package core

// The proxy always uses IETF stream IDs from the client's perspective.
type uberQuicStreamIDManager struct {
	bidirectional  streamIDManager
	unidirectional streamIDManager
}

func newUberQuicStreamIDManager(delegate *Session,
	maxOpenOutgoingBidirectionalStreams, maxOpenOutgoingUnidirectionalStreams,
	maxOpenIncomingBidirectionalStreams, maxOpenIncomingUnidirectionalStreams uint32) uberQuicStreamIDManager {
	return uberQuicStreamIDManager{
		bidirectional: newStreamIDManager(delegate, false,
			maxOpenOutgoingBidirectionalStreams, maxOpenIncomingBidirectionalStreams),
		unidirectional: newStreamIDManager(delegate, true,
			maxOpenOutgoingUnidirectionalStreams, maxOpenIncomingUnidirectionalStreams),
	}
}

func (m *uberQuicStreamIDManager) maybeAllowNewOutgoingBidirectionalStreams(maxOpenStreams uint32) bool {
	return m.bidirectional.maybeAllowNewOutgoingStreams(maxOpenStreams)
}

func (m *uberQuicStreamIDManager) maybeAllowNewOutgoingUnidirectionalStreams(maxOpenStreams uint32) bool {
	return m.unidirectional.maybeAllowNewOutgoingStreams(maxOpenStreams)
}

func (m *uberQuicStreamIDManager) setMaxOpenIncomingBidirectionalStreams(maxOpenStreams uint32) {
	m.bidirectional.setMaxOpenIncomingStreams(maxOpenStreams)
}

func (m *uberQuicStreamIDManager) setMaxOpenIncomingUnidirectionalStreams(maxOpenStreams uint32) {
	m.unidirectional.setMaxOpenIncomingStreams(maxOpenStreams)
}

func (m *uberQuicStreamIDManager) canOpenNextOutgoingBidirectionalStream() bool {
	return m.bidirectional.canOpenNextOutgoingStream()
}

func (m *uberQuicStreamIDManager) canOpenNextOutgoingUnidirectionalStream() bool {
	return m.unidirectional.canOpenNextOutgoingStream()
}

func (m *uberQuicStreamIDManager) getNextOutgoingBidirectionalStreamID() uint32 {
	return m.bidirectional.getNextOutgoingStreamID()
}

func (m *uberQuicStreamIDManager) getNextOutgoingUnidirectionalStreamID() uint32 {
	return m.unidirectional.getNextOutgoingStreamID()
}

func (m *uberQuicStreamIDManager) maybeIncreaseLargestPeerStreamID(id uint32) (bool, string) {
	if isBidirectionalStreamID(id) {
		return m.bidirectional.maybeIncreaseLargestPeerStreamID(id)
	}
	return m.unidirectional.maybeIncreaseLargestPeerStreamID(id)
}

func (m *uberQuicStreamIDManager) onStreamClosed(id uint32) {
	if isBidirectionalStreamID(id) {
		m.bidirectional.onStreamClosed(id)
		return
	}
	m.unidirectional.onStreamClosed(id)
}

func (m *uberQuicStreamIDManager) onStreamsBlockedFrame(frame quicFrame) (bool, string) {
	if frame.typ == fStreamsBlockedUnidirectional {
		return m.unidirectional.onStreamsBlockedFrame(frame)
	}
	return m.bidirectional.onStreamsBlockedFrame(frame)
}

func (m *uberQuicStreamIDManager) isAvailableStream(id uint32) bool {
	if isBidirectionalStreamID(id) {
		return m.bidirectional.isAvailableStream(id)
	}
	return m.unidirectional.isAvailableStream(id)
}

func (m *uberQuicStreamIDManager) maybeSendMaxStreamsFrame() {
	m.unidirectional.maybeSendMaxStreamsFrame()
	m.bidirectional.maybeSendMaxStreamsFrame()
}

func (m *uberQuicStreamIDManager) maxOutgoingBidirectionalStreams() uint32 {
	return m.bidirectional.outgoingMaxStreams
}

func (m *uberQuicStreamIDManager) maxOutgoingUnidirectionalStreams() uint32 {
	return m.unidirectional.outgoingMaxStreams
}

func (m *uberQuicStreamIDManager) outgoingBidirectionalStreamCount() uint32 {
	return m.bidirectional.outgoingStreamCount
}

func (m *uberQuicStreamIDManager) outgoingUnidirectionalStreamCount() uint32 {
	return m.unidirectional.outgoingStreamCount
}
