// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import "fmt"

// ValidateConfigConnectionIds uses only the client side of IETF QUIC.
// The caller propagates the close through the event loop.
func (conn *quicConnection) validateConfigConnectionIDs(config *QuicConfig) bool {
	expectedInitialSourceConnectionID := conn.defaultPath.serverConnectionID
	if config.receivedInitialSourceConnectionID == nil ||
		*config.receivedInitialSourceConnectionID != expectedInitialSourceConnectionID {
		var receivedValue string
		if config.receivedInitialSourceConnectionID != nil {
			receivedValue = config.receivedInitialSourceConnectionID.String()
		} else {
			receivedValue = "none"
		}
		errorDetails := fmt.Sprintf(
			"Bad initial_source_connection_id: expected %s, received %s",
			expectedInitialSourceConnectionID.String(), receivedValue)
		conn.closeConnection(qProtocolViolation, errorDetails, sendConnectionClosePacket)
		return false
	}
	if config.receivedOriginalDestinationConnectionID == nil ||
		*config.receivedOriginalDestinationConnectionID != conn.getOriginalDestinationConnectionID() {
		var receivedValue string
		if config.receivedOriginalDestinationConnectionID != nil {
			receivedValue = config.receivedOriginalDestinationConnectionID.String()
		} else {
			receivedValue = "none"
		}
		errorDetails := fmt.Sprintf(
			"Bad original_destination_connection_id: expected %s, received %s",
			conn.getOriginalDestinationConnectionID().String(), receivedValue)
		conn.closeConnection(qProtocolViolation, errorDetails, sendConnectionClosePacket)
		return false
	}
	if conn.retrySourceConnectionID != nil {
		if config.receivedRetrySourceConnectionID == nil ||
			*config.receivedRetrySourceConnectionID != *conn.retrySourceConnectionID {
			var receivedValue string
			if config.receivedRetrySourceConnectionID != nil {
				receivedValue = config.receivedRetrySourceConnectionID.String()
			} else {
				receivedValue = "none"
			}
			errorDetails := fmt.Sprintf(
				"Bad retry_source_connection_id: expected %s, received %s",
				conn.retrySourceConnectionID.String(), receivedValue)
			conn.closeConnection(qProtocolViolation, errorDetails, sendConnectionClosePacket)
			return false
		}
	} else {
		if config.receivedRetrySourceConnectionID != nil {
			errorDetails := "Bad retry_source_connection_id: did not receive RETRY but " +
				"received " + config.receivedRetrySourceConnectionID.String()
			conn.closeConnection(qProtocolViolation, errorDetails, sendConnectionClosePacket)
			return false
		}
	}
	return true
}

func (conn *quicConnection) setFromConfig(config *QuicConfig) {
	if config.negotiated {
		// ShouldFixTimeouts requires FTOE. The proxy sends ORIG and has no
		// independent client options or server-side timeout policy.
		conn.setNetworkTimeouts(infiniteDuration, config.idleNetworkTimeout())
		conn.idleTimeoutConnectionCloseBehavior = silentClose
		if !conn.validateConfigConnectionIDs(config) {
			return
		}
		conn.supportKeyUpdateForConnection = conn.framer.version.isIETFQuic()
		conn.framer.setKeyUpdateSupportForConnection(conn.supportKeyUpdateForConnection)
	} else {
		conn.setNetworkTimeouts(config.maxTimeBeforeCryptoHandshake, config.maxIdleTimeBeforeCryptoHandshake)
	}
	if pref := config.preferredAddressConnectionIDAndToken; conn.framer.version.isIETFQuic() && pref != nil {
		frame := newConnectionIDFrame{
			connectionID:        pref.connectionID,
			statelessResetToken: pref.statelessResetToken,
			sequenceNumber:      1,
			retirePriorTo:       0,
		}
		conn.onNewConnectionIDFrameInner(frame)
	}
	if config.connectionMigrationDisabled.hasReceiveValue {
		conn.activeMigrationDisabled = true
	}
	conn.sentPacketManager.setFromConfig(config)
	conn.maxUndecryptablePackets = config.maxUndecryptablePackets
	if config.receivedStatelessResetToken != nil {
		conn.defaultPath.statelessResetToken = config.receivedStatelessResetToken
	}
	if config.ackDelayExponent.hasReceiveValue {
		conn.framer.peerAckDelayExponent = config.ackDelayExponent.receiveValue
	}
	// SupportsServerPreferredAddress is true for clients. Without SPA2
	// the session is notified only after handshake confirmation.
	if conn.framer.version.isIETFQuic() && config.preferredAddressConnectionIDAndToken != nil {
		local := conn.defaultPath.selfAddress.Addr()
		if local.Is4() && config.receivedAlternateServerAddressIPv4.IsValid() {
			conn.receivedServerPreferredAddress = config.receivedAlternateServerAddressIPv4
		} else if local.Is6() && config.receivedAlternateServerAddressIPv6.IsValid() {
			conn.receivedServerPreferredAddress = config.receivedAlternateServerAddressIPv6
		}
	}
	if config.maxUDPPayloadSize.hasReceiveValue {
		conn.peerMaxPacketSize = config.maxUDPPayloadSize.receiveValue
		conn.packetCreator.setMaxPacketLength(conn.getLimitedMaxPacketSize(conn.packetCreator.maxPacketLength))
	}
	if config.maxDatagramFrameSize.hasReceiveValue {
		conn.packetCreator.setMaxDatagramFrameSize(config.maxDatagramFrameSize.receiveValue)
	}
}
