// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_stream_id_manager.cc in NaiveProxy v154.0.8037.49-5.

package core

import "fmt"

type streamIDManager struct {
	delegate       *Session
	unidirectional bool

	outgoingMaxStreams   uint32
	nextOutgoingStreamID uint32
	outgoingStreamCount  uint32

	incomingActualMaxStreams      uint32
	incomingAdvertisedMaxStreams  uint32
	incomingInitialMaxOpenStreams uint32
	incomingStreamCount           uint32
	availableStreams              map[uint32]struct{}
	largestPeerCreatedStreamID    uint32
}

func newStreamIDManager(delegate *Session, unidirectional bool, maxAllowedOutgoingStreams, maxAllowedIncomingStreams uint32) streamIDManager {
	m := streamIDManager{
		delegate:                      delegate,
		unidirectional:                unidirectional,
		outgoingMaxStreams:            maxAllowedOutgoingStreams,
		incomingActualMaxStreams:      maxAllowedIncomingStreams,
		incomingAdvertisedMaxStreams:  maxAllowedIncomingStreams,
		incomingInitialMaxOpenStreams: maxAllowedIncomingStreams,
		largestPeerCreatedStreamID:    getInvalidStreamID(),
		availableStreams:              make(map[uint32]struct{}),
	}
	m.nextOutgoingStreamID = m.getFirstOutgoingStreamID()
	return m
}

func (m *streamIDManager) onStreamsBlockedFrame(f streamsBlockedFrame) (bool, string) {
	if f.streamCount > m.incomingAdvertisedMaxStreams {
		return false, fmt.Sprintf("StreamsBlockedFrame's stream count %d exceeds incoming max stream %d", f.streamCount, m.incomingAdvertisedMaxStreams)
	}
	if m.incomingAdvertisedMaxStreams == m.incomingActualMaxStreams {
		return true, ""
	}
	if f.streamCount < m.incomingActualMaxStreams && m.delegate.canSendMaxStreams() {
		m.sendMaxStreamsFrame()
	}
	return true, ""
}

func (m *streamIDManager) maybeAllowNewOutgoingStreams(maxOpenStreams uint32) bool {
	if maxOpenStreams <= m.outgoingMaxStreams {
		return false
	}
	m.outgoingMaxStreams = min(maxOpenStreams, getMaxStreamCount())
	return true
}

func (m *streamIDManager) setMaxOpenIncomingStreams(maxOpenStreams uint32) {
	m.incomingActualMaxStreams = maxOpenStreams
	m.incomingAdvertisedMaxStreams = maxOpenStreams
	m.incomingInitialMaxOpenStreams = maxOpenStreams
}

func (m *streamIDManager) maybeSendMaxStreamsFrame() {
	// quic_max_streams_window_divisor in quiche/common/quiche_protocol_flags_list.h.
	const divisor = 2
	if divisor > 0 {
		if m.incomingAdvertisedMaxStreams-m.incomingStreamCount > m.incomingInitialMaxOpenStreams/divisor {
			return
		}
	}
	if m.delegate.canSendMaxStreams() && m.incomingAdvertisedMaxStreams < m.incomingActualMaxStreams {
		m.sendMaxStreamsFrame()
	}
}

func (m *streamIDManager) sendMaxStreamsFrame() {
	m.incomingAdvertisedMaxStreams = m.incomingActualMaxStreams
	m.delegate.sendMaxStreams(m.incomingAdvertisedMaxStreams, m.unidirectional)
}

func (m *streamIDManager) onStreamClosed(id uint32) {
	if isOutgoingStreamID(id) {
		return
	}
	if m.incomingActualMaxStreams == getMaxStreamCount() {
		return
	}
	m.incomingActualMaxStreams++
	m.maybeSendMaxStreamsFrame()
}

func (m *streamIDManager) getNextOutgoingStreamID() uint32 {
	id := m.nextOutgoingStreamID
	m.nextOutgoingStreamID += streamIDDelta()
	m.outgoingStreamCount++
	return id
}

func (m *streamIDManager) canOpenNextOutgoingStream() bool {
	return m.outgoingStreamCount < m.outgoingMaxStreams
}

func (m *streamIDManager) maybeIncreaseLargestPeerStreamID(streamID uint32) (bool, string) {
	// QUICHE uses 32-bit QuicStreamId and QuicStreamCount. The framer has
	// checked the wire value before delivering the frame.
	if _, available := m.availableStreams[streamID]; available {
		delete(m.availableStreams, streamID)
		return true, ""
	}
	delta := streamIDDelta()
	var leastNewStreamID uint32
	if m.largestPeerCreatedStreamID == getInvalidStreamID() {
		leastNewStreamID = m.getFirstIncomingStreamID()
	} else {
		leastNewStreamID = m.largestPeerCreatedStreamID + delta
	}
	streamCountIncrement := (streamID-leastNewStreamID)/delta + 1
	if m.incomingStreamCount+streamCountIncrement > m.incomingAdvertisedMaxStreams {
		return false, fmt.Sprintf("Stream id %d would exceed stream count limit %d", streamID, m.incomingAdvertisedMaxStreams)
	}
	for id := leastNewStreamID; id < streamID; id += delta {
		m.availableStreams[id] = struct{}{}
	}
	m.incomingStreamCount += streamCountIncrement
	m.largestPeerCreatedStreamID = streamID
	return true, ""
}

func (m *streamIDManager) isAvailableStream(id uint32) bool {
	if isOutgoingStreamID(id) {
		return id >= m.nextOutgoingStreamID
	}
	if m.largestPeerCreatedStreamID == getInvalidStreamID() || id > m.largestPeerCreatedStreamID {
		return true
	}
	_, available := m.availableStreams[id]
	return available
}

func (m *streamIDManager) getFirstOutgoingStreamID() uint32 {
	if m.unidirectional {
		return getFirstUnidirectionalStreamID(IsClient)
	}
	return getFirstBidirectionalStreamID(IsClient)
}

func (m *streamIDManager) getFirstIncomingStreamID() uint32 {
	if m.unidirectional {
		return getFirstUnidirectionalStreamID(IsServer)
	}
	return getFirstBidirectionalStreamID(IsServer)
}
