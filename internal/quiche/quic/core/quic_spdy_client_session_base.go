// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/quic_spdy_client_session_base.cc in NaiveProxy v154.0.8037.49-5.

package core

func (s *Session) shouldKeepConnectionAlive() bool {
	return s.spdyShouldKeepConnectionAlive() || s.numOutgoingDrainingStreams > 0
}

// OnSettingsFrame checks settings remembered from the previous connection
// before applying peer values. Store the serialized bytes for a new ticket
// only if all checks and the underlying OnSettingsFrame succeeded.
func (s *SpdySession) OnSettingsFrame(frame SettingsFrame) bool {
	if !s.wasZeroRTTRejected {
		if _, found := frame[SettingsMaxFieldSectionSize]; s.MaxOutboundHeaderListSize != ^uint64(0) && !found {
			s.CloseConnectionWithDetails(qHTTPZeroRTTResumptionSettingsMismatch,
				"Server accepted 0-RTT but omitted non-default SETTINGS_MAX_FIELD_SECTION_SIZE")
			return false
		}
		if _, found := frame[SettingsQpackBlockedStreams]; s.Encoder.MaximumBlockedStreams() != 0 && !found {
			s.CloseConnectionWithDetails(qHTTPZeroRTTResumptionSettingsMismatch,
				"Server accepted 0-RTT but omitted non-default SETTINGS_QPACK_BLOCKED_STREAMS")
			return false
		}
		if _, found := frame[SettingsQpackMaxTableCapacity]; s.Encoder.MaximumDynamicTableCapacity() != 0 && !found {
			s.CloseConnectionWithDetails(qHTTPZeroRTTResumptionSettingsMismatch,
				"Server accepted 0-RTT but omitted non-default SETTINGS_QPACK_MAX_TABLE_CAPACITY")
			return false
		}
	}
	if !s.onSettingsFrame(frame) {
		return false
	}
	settingsFrame := SerializeSettingsFrame(frame)
	s.GetMutableCryptoStream().SetServerApplicationStateForResumption(settingsFrame)
	return true
}
