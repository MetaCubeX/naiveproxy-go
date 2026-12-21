// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of QuicSession::SavedConfig in quiche/quic/core/quic_session.{h,cc}
// in NaiveProxy v154.0.8037.49-5.

package core

// The IETF proxy creates streams after discarding the handshake keys.
// Only the three directional windows are queried after DeleteConfig.
type savedConfig struct {
	config                                         *QuicConfig
	initialMaxStreamDataBytesUnidirectional        fixedUint62
	initialMaxStreamDataBytesOutgoingBidirectional fixedUint62
	initialMaxStreamDataBytesIncomingBidirectional fixedUint62
}

func newSavedConfig(config QuicConfig) savedConfig {
	return savedConfig{config: &config}
}

func (s *Session) config() *QuicConfig {
	return s.savedConfig.config
}

func (s *savedConfig) deleteConfig() {
	c := s.config
	if c.initialMaxStreamDataBytesUnidirectional.hasReceiveValue {
		s.initialMaxStreamDataBytesUnidirectional.setReceivedValue(c.initialMaxStreamDataBytesUnidirectional.receiveValue)
	}
	if c.initialMaxStreamDataBytesOutgoingBidirectional.hasReceiveValue {
		s.initialMaxStreamDataBytesOutgoingBidirectional.setReceivedValue(c.initialMaxStreamDataBytesOutgoingBidirectional.receiveValue)
	}
	if c.initialMaxStreamDataBytesIncomingBidirectional.hasReceiveValue {
		s.initialMaxStreamDataBytesIncomingBidirectional.setReceivedValue(c.initialMaxStreamDataBytesIncomingBidirectional.receiveValue)
	}

	s.initialMaxStreamDataBytesUnidirectional.setSendValue(c.getInitialMaxStreamDataBytesUnidirectionalToSend())
	s.initialMaxStreamDataBytesOutgoingBidirectional.setSendValue(c.getInitialMaxStreamDataBytesOutgoingBidirectionalToSend())
	s.initialMaxStreamDataBytesIncomingBidirectional.setSendValue(c.getInitialMaxStreamDataBytesIncomingBidirectionalToSend())
	s.config = nil
}

func (s *savedConfig) hasReceivedInitialMaxStreamDataBytesUnidirectional() bool {
	if s.config == nil {
		return s.initialMaxStreamDataBytesUnidirectional.hasReceiveValue
	}
	return s.config.initialMaxStreamDataBytesUnidirectional.hasReceiveValue
}

func (s *savedConfig) hasReceivedInitialMaxStreamDataBytesOutgoingBidirectional() bool {
	if s.config == nil {
		return s.initialMaxStreamDataBytesOutgoingBidirectional.hasReceiveValue
	}
	return s.config.initialMaxStreamDataBytesOutgoingBidirectional.hasReceiveValue
}

func (s *savedConfig) hasReceivedInitialMaxStreamDataBytesIncomingBidirectional() bool {
	if s.config == nil {
		return s.initialMaxStreamDataBytesIncomingBidirectional.hasReceiveValue
	}
	return s.config.initialMaxStreamDataBytesIncomingBidirectional.hasReceiveValue
}

func (s *savedConfig) receivedInitialMaxStreamDataBytesUnidirectional() uint64 {
	if s.config == nil {
		return s.initialMaxStreamDataBytesUnidirectional.receiveValue
	}
	return s.config.initialMaxStreamDataBytesUnidirectional.receiveValue
}

func (s *savedConfig) receivedInitialMaxStreamDataBytesOutgoingBidirectional() uint64 {
	if s.config == nil {
		return s.initialMaxStreamDataBytesOutgoingBidirectional.receiveValue
	}
	return s.config.initialMaxStreamDataBytesOutgoingBidirectional.receiveValue
}

func (s *savedConfig) receivedInitialMaxStreamDataBytesIncomingBidirectional() uint64 {
	if s.config == nil {
		return s.initialMaxStreamDataBytesIncomingBidirectional.receiveValue
	}
	return s.config.initialMaxStreamDataBytesIncomingBidirectional.receiveValue
}

func (s *savedConfig) getInitialMaxStreamDataBytesUnidirectionalToSend() uint64 {
	if s.config == nil {
		return s.initialMaxStreamDataBytesUnidirectional.sendValue
	}
	return s.config.getInitialMaxStreamDataBytesUnidirectionalToSend()
}

func (s *savedConfig) getInitialMaxStreamDataBytesOutgoingBidirectionalToSend() uint64 {
	if s.config == nil {
		return s.initialMaxStreamDataBytesOutgoingBidirectional.sendValue
	}
	return s.config.getInitialMaxStreamDataBytesOutgoingBidirectionalToSend()
}

func (s *savedConfig) getInitialMaxStreamDataBytesIncomingBidirectionalToSend() uint64 {
	if s.config == nil {
		return s.initialMaxStreamDataBytesIncomingBidirectional.sendValue
	}
	return s.config.getInitialMaxStreamDataBytesIncomingBidirectionalToSend()
}
