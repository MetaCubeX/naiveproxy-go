// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_session.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"time"
)

func zeroRTTLimitReduced(rejected bool, detail string) error {
	if rejected {
		return newConnectionCloseFrame(qZeroRTTRejectionLimitReduced, 0, "Server rejected 0-RTT, aborting because "+detail, 0)
	}
	return newConnectionCloseFrame(qZeroRTTResumptionLimitReduced, 0, detail, 0)
}

func (s *Session) onConfigNegotiated() error {
	if s.isConfigured && s.encryptionLevel != application {
		return newConnectionCloseFrame(qInternalError, 0, "1-RTT keys missing when config is negotiated for the second time.", 0)
	}
	if err := s.setFromConfig(s.config()); err != nil {
		return err
	}

	config := s.config()
	var maxStreams uint32
	if config.maxBidirectionalStreams.hasReceiveValue {
		maxStreams = config.maxBidirectionalStreams.receiveValue
	}
	if s.wasZeroRTTRejected && maxStreams < s.ietfStreamIDManager.outgoingBidirectionalStreamCount() {
		return newConnectionCloseFrame(qZeroRTTUnretransmittable, 0, fmt.Sprintf(
			"Server rejected 0-RTT, aborting because new bidirectional initial stream limit %d is less than current open streams: %d",
			maxStreams, s.ietfStreamIDManager.outgoingBidirectionalStreamCount()), 0)
	}
	if maxStreams < s.ietfStreamIDManager.maxOutgoingBidirectionalStreams() {
		return zeroRTTLimitReduced(s.wasZeroRTTRejected, fmt.Sprintf(
			"new bidirectional limit %d decreases the current limit: %d", maxStreams, s.ietfStreamIDManager.maxOutgoingBidirectionalStreams()))
	}
	if s.ietfStreamIDManager.maybeAllowNewOutgoingBidirectionalStreams(maxStreams) {
		s.onCanCreateNewOutgoingStream(false)
	}

	maxStreams = 0
	if config.maxUnidirectionalStreams.hasReceiveValue {
		maxStreams = config.maxUnidirectionalStreams.receiveValue
	}
	if s.wasZeroRTTRejected && maxStreams < s.ietfStreamIDManager.outgoingUnidirectionalStreamCount() {
		return newConnectionCloseFrame(qZeroRTTUnretransmittable, 0, fmt.Sprintf(
			"Server rejected 0-RTT, aborting because new unidirectional initial stream limit %d is less than current open streams: %d",
			maxStreams, s.ietfStreamIDManager.outgoingUnidirectionalStreamCount()), 0)
	}
	if maxStreams < s.ietfStreamIDManager.maxOutgoingUnidirectionalStreams() {
		return zeroRTTLimitReduced(s.wasZeroRTTRejected, fmt.Sprintf(
			"new unidirectional limit %d decreases the current limit: %d", maxStreams, s.ietfStreamIDManager.maxOutgoingUnidirectionalStreams()))
	}
	if s.ietfStreamIDManager.maybeAllowNewOutgoingUnidirectionalStreams(maxStreams) {
		s.onCanCreateNewOutgoingStream(true)
	}

	s.ietfStreamIDManager.setMaxOpenIncomingBidirectionalStreams(config.maxBidirectionalStreams.sendValue)
	s.ietfStreamIDManager.setMaxOpenIncomingUnidirectionalStreams(config.maxUnidirectionalStreams.sendValue)
	if config.initialMaxStreamDataBytesOutgoingBidirectional.hasReceiveValue {
		if err := s.onNewStreamOutgoingBidirectionalFlowControlWindow(config.initialMaxStreamDataBytesOutgoingBidirectional.receiveValue); err != nil {
			return err
		}
	}
	if config.initialMaxStreamDataBytesIncomingBidirectional.hasReceiveValue {
		if err := s.onNewStreamIncomingBidirectionalFlowControlWindow(config.initialMaxStreamDataBytesIncomingBidirectional.receiveValue); err != nil {
			return err
		}
	}
	if config.initialMaxStreamDataBytesUnidirectional.hasReceiveValue {
		if err := s.onNewStreamUnidirectionalFlowControlWindow(config.initialMaxStreamDataBytesUnidirectional.receiveValue); err != nil {
			return err
		}
	}
	if config.initialSessionFlowControlWindowBytes.hasReceiveValue {
		if err := s.onNewSessionFlowControlWindow(config.initialSessionFlowControlWindowBytes.receiveValue); err != nil {
			return err
		}
	}
	s.isConfigured = true
	// The proxy's loss detector has no OnConfigNegotiated action. Resume
	// writes here unless packet processing or an outstanding socket write
	// owns the flusher. Those paths resume the session when they finish.
	if !s.framer.isProcessingPacket && s.writer != nil && !s.writer.isWriteBlocked() && s.bufferedPackets.Empty() && s.willingAndAbleToWrite() {
		flusher := s.scopedPacketFlusher(nil, time.Now())
		s.onCanWrite(&flusher)
		return flusher.submit()
	}
	return nil
}

func (s *Session) onNewStreamUnidirectionalFlowControlWindow(newWindow uint64) error {
	for id, stream := range s.streamMap {
		if isBidirectionalStreamID(id) {
			continue
		}
		if !isOutgoingStreamID(id) {
			continue
		}
		if err := stream.maybeConfigSendWindowOffset(newWindow, s.wasZeroRTTRejected); err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) onNewStreamOutgoingBidirectionalFlowControlWindow(newWindow uint64) error {
	for id, stream := range s.streamMap {
		if !isBidirectionalStreamID(id) {
			continue
		}
		if !isOutgoingStreamID(id) {
			continue
		}
		if err := stream.maybeConfigSendWindowOffset(newWindow, s.wasZeroRTTRejected); err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) onNewStreamIncomingBidirectionalFlowControlWindow(newWindow uint64) error {
	for id, stream := range s.streamMap {
		if !isBidirectionalStreamID(id) {
			continue
		}
		if isOutgoingStreamID(id) {
			continue
		}
		if err := stream.maybeConfigSendWindowOffset(newWindow, s.wasZeroRTTRejected); err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) onNewSessionFlowControlWindow(newWindow uint64) error {
	if s.wasZeroRTTRejected && newWindow < s.flowController.bytesSent {
		return newConnectionCloseFrame(qZeroRTTUnretransmittable, 0, fmt.Sprintf("Server rejected 0-RTT. Aborting because the client received session flow control send window: %d, which is below currently used: %d", newWindow, s.flowController.bytesSent), 0)
	}
	if newWindow < s.flowController.sendWindowOffset {
		return zeroRTTLimitReduced(s.wasZeroRTTRejected, fmt.Sprintf("new session max data %d decreases current limit: %d", newWindow, s.flowController.sendWindowOffset))
	}
	s.flowController.updateSendWindowOffset(newWindow)
	return nil
}

func (s *Session) discardOldDecryptionKey(level encryptionLevel) {
	s.removeDecrypter(level)
}

func (s *Session) discardOldEncryptionKey(level encryptionLevel, now time.Time) {
	s.removeEncrypter(level)
	switch level {
	case initial:
		s.neuterUnencryptedData(now)
	case handshake:
		s.neuterHandshakeData(now)
	}
}

func (s *Session) neuterHandshakeData(now time.Time) {
	s.cryptoStream.neuterStreamDataOfEncryptionLevel(handshake)
	s.onHandshakeComplete(now)
	s.savedConfig.deleteConfig()
}

func (s *Session) onZeroRTTRejected() {
	s.wasZeroRTTRejected = true
	// QuicSpdySession reads QuicSession::was_zero_rtt_rejected() even
	// when the peer sends no ALPS. Publish it to the separate Go object.
	if app := s.application; app != nil {
		app.OnZeroRTTRejected()
	}
	s.sentPacketManager.markZeroRTTPacketsForRetransmission()
	if s.encryptionLevel == application {
		s.fail(newConnectionCloseFrame(qInternalError, 0, "1-RTT keys already available when 0-RTT is rejected.", 0), false)
	}
}

func (s *Session) fillTransportParameters(params *transportParameters) {
	if s.version().isIETFQuic() {
		id := s.packetCreator.clientConnectionID
		s.config().initialSourceConnectionIDToSend = &id
	}
	s.config().fillTransportParameters(params)
}

func (s *Session) processTransportParameters(params *transportParameters, isResumption bool) error {
	return s.config().processTransportParameters(params, isResumption)
}
