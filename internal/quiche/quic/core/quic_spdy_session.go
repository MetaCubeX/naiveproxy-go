// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/{quic_spdy_session,quic_spdy_client_session_base}.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

func (s *Session) shouldKeepConnectionAlive() bool {
	return s.getNumActiveStreams()+s.pendingStreamMap.size() > 0 || s.numOutgoingDrainingStreams > 0
}

func (s *Session) usesPendingStreamForFrame(typ uint64, streamID uint32) bool {
	return s.application != nil && (typ == fStream || typ == fRSTStream) &&
		getStreamType(streamID, s.isIncomingStream(streamID)) == readUnidirectional
}

func (s *Session) processReadUnidirectionalPendingStream(pending *pendingStream) (*Stream, error) {
	iov := pending.sequencer.getReadableRegion()
	if len(iov) == 0 {
		return nil, nil
	}
	reader := newReader(iov)
	streamTypeLength := reader.PeekVarInt62Length()
	var streamType uint64
	if !reader.ReadVarInt62(&streamType) {
		if pending.sequencer.numBytesBuffered() == pending.sequencer.closeOffset {
			pending.markConsumed(pending.sequencer.closeOffset)
		}
		return nil, nil
	}
	pending.markConsumed(uint64(streamTypeLength))

	// The HTTP/3 session owns the control stream and two QPACK decoders.
	// As in OnAlpsData, it may reenter the transport.
	app := s.application
	s.mu.Unlock()
	onDataAvailable, err := app.ProcessReadUnidirectionalPendingStream(streamType, &pending.Stream)
	s.mu.Lock()
	if s.err != nil {
		return nil, s.err
	}
	if err != nil {
		return nil, err
	}
	if onDataAvailable != nil {
		stream := newStreamFromPending(pending, true)
		stream.onDataAvailable = onDataAvailable
		stream.staticType = streamType
		stream.sequencer.levelTriggered = streamType == 0
		stream.sequencer.setBlockedUntilFlush()
		s.activateStream(stream)
		return stream, nil
	}

	s.flusher.bundleControl = true
	s.maybeSendStopSendingFrame(pending.id, resetErrorFromInternal(rStreamStreamCreationError))
	pending.stopReading()
	s.flusher.bundleControl = false
	return nil, s.err
}

// The decoder reenters WriteOrBufferData while holding the HTTP/3 lock.
func (s *Session) maybeBundleOpportunistically() {
	app := s.application
	if app == nil {
		return
	}
	s.mu.Unlock()
	app.MaybeBundleOpportunistically()
	s.mu.Lock()
}

// An opportunistic stream or control write shares the outer packet.
// The QPACK sender emptied its buffer before calling WriteOrBufferData.
// Its nested visit can bundle an ACK without reentering HTTP/3.
func (s *Session) packetForBundledData() *packetBuilder {
	if !s.creator.flusherAttached || !s.cryptoStream.encryptionEstablished || s.writer != nil && s.writer.isWriteBlocked() {
		return nil
	}
	level := s.framer.getEncryptionLevelToSendApplicationData()
	if p := &s.creator.packet; p.framer != nil && p.encryptionLevel != level {
		return nil
	}
	now := time.Now()
	// ConsumeData and ConsumeRetransmittableControlFrame check write
	// permission after bundling. An ACK can start a packet during pacing.
	f := s.scopedPacketFlusher(nil, now)
	p := f.packetAtLevel(level)
	if p != nil {
		s.maybeBundleAck(p, now)
	}
	return p
}

// The decoder can synchronously enqueue QPACK instructions while processing
// STREAM. Resume those writes in the enclosing ProcessUdpPacket flusher before
// STOP_SENDING and RESET_STREAM. Other writes retain their original scope.
func (s *Session) bundleForReset(maybeBundle func()) {
	priorWrites := len(s.flusher.direct)
	s.flusher.depth++
	s.mu.Unlock()
	maybeBundle()
	s.mu.Lock()
	s.flusher.depth--
	if s.framer.isProcessingPacket {
		s.takeWriteCompletion()
	}
	if s.err != nil || !s.cryptoStream.encryptionEstablished || s.flusher.depth != 0 {
		return
	}
	// While the writer owns the packet buffer, OnCanWrite will resume
	// these instructions before the control frame that triggered them.
	if len(s.flusher.direct) > priorWrites {
		s.flusher.beforeControl = len(s.flusher.direct)
	}
	if priorWrites == 0 && s.flusher.active.stream == nil {
		if p := s.packetForBundledData(); p != nil {
			s.flusher.flushDirectWrites(p)
		}
	}
}

func (s *Session) onSpdyNewEncryptionKeyAvailable(level encryptionLevel, encrypter *packetCrypter) error {
	s.onSessionNewEncryptionKeyAvailable(level, encrypter)
	if s.cryptoStream.encryptionEstablished && s.application != nil {
		app := s.application
		s.mu.Unlock()
		err := app.SendInitialData()
		s.mu.Lock()
		if s.err != nil {
			return s.err
		}
		return err
	}
	return nil
}

func (s *Session) onDatagramReceived(datagram []byte) error {
	app := s.application
	if app == nil {
		return nil
	}
	s.mu.Unlock()
	err := app.OnDatagramReceived(datagram)
	s.mu.Lock()
	if s.err != nil {
		return s.err
	}
	return err
}
