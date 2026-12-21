// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_session.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"time"
)

func (s *Session) onConfigNegotiated() {
	if s.isConfigured && s.encryptionLevel != application {
		s.closeConnection(qInternalError, "1-RTT keys missing when config is negotiated for the second time.", sendConnectionClosePacket)
		return
	}
	s.setFromConfig(s.config())

	config := s.config()
	var maxStreams uint32
	if config.maxBidirectionalStreams.hasReceiveValue {
		maxStreams = config.maxBidirectionalStreams.receiveValue
	}
	if s.wasZeroRTTRejected && maxStreams < s.ietfStreamIDManager.outgoingBidirectionalStreamCount() {
		s.closeConnection(qZeroRTTUnretransmittable, fmt.Sprintf(
			"Server rejected 0-RTT, aborting because new bidirectional initial stream limit %d is less than current open streams: %d",
			maxStreams, s.ietfStreamIDManager.outgoingBidirectionalStreamCount()), sendConnectionClosePacket)
		return
	}
	if maxStreams < s.ietfStreamIDManager.maxOutgoingBidirectionalStreams() {
		errorCode := qZeroRTTResumptionLimitReduced
		errorDetails := fmt.Sprintf(
			"new bidirectional limit %d decreases the current limit: %d", maxStreams, s.ietfStreamIDManager.maxOutgoingBidirectionalStreams())
		if s.wasZeroRTTRejected {
			errorCode = qZeroRTTRejectionLimitReduced
			errorDetails = "Server rejected 0-RTT, aborting because " + errorDetails
		}
		s.closeConnection(errorCode, errorDetails, sendConnectionClosePacket)
		return
	}
	if s.ietfStreamIDManager.maybeAllowNewOutgoingBidirectionalStreams(maxStreams) {
		s.onCanCreateNewOutgoingStream(false)
	}

	maxStreams = 0
	if config.maxUnidirectionalStreams.hasReceiveValue {
		maxStreams = config.maxUnidirectionalStreams.receiveValue
	}
	if s.wasZeroRTTRejected && maxStreams < s.ietfStreamIDManager.outgoingUnidirectionalStreamCount() {
		s.closeConnection(qZeroRTTUnretransmittable, fmt.Sprintf(
			"Server rejected 0-RTT, aborting because new unidirectional initial stream limit %d is less than current open streams: %d",
			maxStreams, s.ietfStreamIDManager.outgoingUnidirectionalStreamCount()), sendConnectionClosePacket)
		return
	}
	if maxStreams < s.ietfStreamIDManager.maxOutgoingUnidirectionalStreams() {
		errorCode := qZeroRTTResumptionLimitReduced
		errorDetails := fmt.Sprintf(
			"new unidirectional limit %d decreases the current limit: %d", maxStreams, s.ietfStreamIDManager.maxOutgoingUnidirectionalStreams())
		if s.wasZeroRTTRejected {
			errorCode = qZeroRTTRejectionLimitReduced
			errorDetails = "Server rejected 0-RTT, aborting because " + errorDetails
		}
		s.closeConnection(errorCode, errorDetails, sendConnectionClosePacket)
		return
	}
	if s.ietfStreamIDManager.maybeAllowNewOutgoingUnidirectionalStreams(maxStreams) {
		s.onCanCreateNewOutgoingStream(true)
	}

	s.ietfStreamIDManager.setMaxOpenIncomingBidirectionalStreams(config.maxBidirectionalStreams.sendValue)
	s.ietfStreamIDManager.setMaxOpenIncomingUnidirectionalStreams(config.maxUnidirectionalStreams.sendValue)
	if config.initialMaxStreamDataBytesOutgoingBidirectional.hasReceiveValue {
		s.onNewStreamOutgoingBidirectionalFlowControlWindow(config.initialMaxStreamDataBytesOutgoingBidirectional.receiveValue)
	}
	if config.initialMaxStreamDataBytesIncomingBidirectional.hasReceiveValue {
		s.onNewStreamIncomingBidirectionalFlowControlWindow(config.initialMaxStreamDataBytesIncomingBidirectional.receiveValue)
	}
	if config.initialMaxStreamDataBytesUnidirectional.hasReceiveValue {
		s.onNewStreamUnidirectionalFlowControlWindow(config.initialMaxStreamDataBytesUnidirectional.receiveValue)
	}
	if config.initialSessionFlowControlWindowBytes.hasReceiveValue {
		s.onNewSessionFlowControlWindow(config.initialSessionFlowControlWindowBytes.receiveValue)
	}
	s.isConfigured = true
	// QuicConnection::OnConfigNegotiated only calls the client's empty
	// UberLossAlgorithm::OnConfigNegotiated.
	if !s.framer.isProcessingPacket {
		s.onCanWrite()
	}
}

func (s *Session) onNewStreamUnidirectionalFlowControlWindow(newWindow uint64) {
	for id, stream := range s.streamMap {
		if isBidirectionalStreamID(id) {
			continue
		}
		if !isOutgoingStreamID(id) {
			continue
		}
		if !stream.maybeConfigSendWindowOffset(newWindow, s.wasZeroRTTRejected) {
			return
		}
	}
}

func (s *Session) onNewStreamOutgoingBidirectionalFlowControlWindow(newWindow uint64) {
	for id, stream := range s.streamMap {
		if !isBidirectionalStreamID(id) {
			continue
		}
		if !isOutgoingStreamID(id) {
			continue
		}
		if !stream.maybeConfigSendWindowOffset(newWindow, s.wasZeroRTTRejected) {
			return
		}
	}
}

func (s *Session) onNewStreamIncomingBidirectionalFlowControlWindow(newWindow uint64) {
	for id, stream := range s.streamMap {
		if !isBidirectionalStreamID(id) {
			continue
		}
		if isOutgoingStreamID(id) {
			continue
		}
		if !stream.maybeConfigSendWindowOffset(newWindow, s.wasZeroRTTRejected) {
			return
		}
	}
}

func (s *Session) onNewSessionFlowControlWindow(newWindow uint64) {
	if s.wasZeroRTTRejected && newWindow < s.flowController.bytesSent {
		s.closeConnection(qZeroRTTUnretransmittable, fmt.Sprintf("Server rejected 0-RTT. Aborting because the client received session flow control send window: %d, which is below currently used: %d", newWindow, s.flowController.bytesSent), sendConnectionClosePacket)
		return
	}
	if newWindow < s.flowController.sendWindowOffset {
		errorCode := qZeroRTTResumptionLimitReduced
		errorDetails := fmt.Sprintf("new session max data %d decreases current limit: %d", newWindow, s.flowController.sendWindowOffset)
		if s.wasZeroRTTRejected {
			errorCode = qZeroRTTRejectionLimitReduced
			errorDetails = "Server rejected 0-RTT, aborting because " + errorDetails
		}
		s.closeConnection(errorCode, errorDetails, sendConnectionClosePacket)
		return
	}
	s.flowController.updateSendWindowOffset(newWindow)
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
	s.sentPacketManager.markZeroRTTPacketsForRetransmission()
	if s.encryptionLevel == application {
		s.closeConnection(qInternalError, "1-RTT keys already available when 0-RTT is rejected.", sendConnectionClosePacket)
	}
}

func (s *Session) fillTransportParameters(params *transportParameters) bool {
	if s.version().isIETFQuic() {
		id := s.defaultPath.clientConnectionID
		s.config().initialSourceConnectionIDToSend = &id
	}
	return s.config().fillTransportParameters(params)
}

func (s *Session) processTransportParameters(params *transportParameters, isResumption bool) (QuicErrorCode, string) {
	return s.config().processTransportParameters(params, isResumption)
}
