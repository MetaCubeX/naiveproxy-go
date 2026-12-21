// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/{quic_spdy_session,quic_spdy_client_session_base}.cc in NaiveProxy v154.0.8037.49-5.

package core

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
	onDataAvailable, err := s.application.ProcessReadUnidirectionalPendingStream(streamType, &pending.Stream)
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

	s.maybeSendStopSendingFrame(pending.id, resetErrorFromInternal(rStreamStreamCreationError))
	pending.stopReading()
	return nil, s.err
}

// The HTTP/3 visitor may synchronously write QPACK instructions.
func (s *Session) maybeBundleOpportunistically() {
	if s.application == nil {
		return
	}
	s.application.MaybeBundleOpportunistically()
}

func (s *Session) onSpdyNewEncryptionKeyAvailable(level encryptionLevel, encrypter *packetCrypter) error {
	s.onSessionNewEncryptionKeyAvailable(level, encrypter)
	if s.cryptoStream.encryptionEstablished && s.application != nil {
		err := s.application.SendInitialData()
		if s.err != nil {
			return s.err
		}
		return err
	}
	return nil
}

func (s *Session) onDatagramReceived(datagram []byte) error {
	if s.application == nil {
		return nil
	}
	err := s.application.OnDatagramReceived(datagram)
	if s.err != nil {
		return s.err
	}
	return err
}
