// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_config.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"net/netip"
	"time"
)

// QuicFixedUint32 and QuicFixedUint62 have independent send and receive
// values. Legacy handshake-message tags do not enter the IETF TLS path.
type fixedUint32 struct {
	hasSendValue, hasReceiveValue bool
	sendValue, receiveValue       uint32
}

func (f *fixedUint32) setSendValue(value uint32) {
	f.hasSendValue = true
	f.sendValue = value
}

func (f *fixedUint32) setReceivedValue(value uint32) {
	f.hasReceiveValue = true
	f.receiveValue = value
}

type fixedUint62 struct {
	hasSendValue, hasReceiveValue bool
	sendValue, receiveValue       uint64
}

func (f *fixedUint62) setSendValue(value uint64) {
	if value > maxVarInt {
		value = maxVarInt
	}
	f.hasSendValue = true
	f.sendValue = value
}

func (f *fixedUint62) setReceivedValue(value uint64) {
	f.hasReceiveValue = true
	f.receiveValue = value
}

// QuicFixedTagVector distinguishes unset values (nil) from an empty list.
type fixedTagVector struct {
	sendValues, receiveValues []uint32
}

func (f *fixedTagVector) setSendValues(values []uint32) {
	f.sendValues = append([]uint32{}, values...)
}

func (f *fixedTagVector) setReceivedValues(values []uint32) {
	f.receiveValues = append([]uint32{}, values...)
}

type connectionIDAndToken struct {
	connectionID        connectionID
	statelessResetToken [statelessResetTokenLength]byte
}

type QuicConfig struct {
	negotiated                                     bool
	maxTimeBeforeCryptoHandshake                   time.Duration
	maxIdleTimeBeforeCryptoHandshake               time.Duration
	maxUndecryptablePackets                        int
	connectionOptions                              fixedTagVector
	maxIdleTimeoutToSend                           time.Duration
	receivedMaxIdleTimeout                         time.Duration
	maxBidirectionalStreams                        fixedUint32
	maxUnidirectionalStreams                       fixedUint32
	initialRoundTripTimeUS                         fixedUint62
	initialMaxStreamDataBytesIncomingBidirectional fixedUint62
	initialMaxStreamDataBytesOutgoingBidirectional fixedUint62
	initialMaxStreamDataBytesUnidirectional        fixedUint62
	initialStreamFlowControlWindowBytes            fixedUint62
	initialSessionFlowControlWindowBytes           fixedUint62
	connectionMigrationDisabled                    fixedUint32
	receivedAlternateServerAddressIPv6             netip.AddrPort
	receivedAlternateServerAddressIPv4             netip.AddrPort
	preferredAddressConnectionIDAndToken           *connectionIDAndToken
	receivedStatelessResetToken                    []byte
	maxAckDelayMS                                  fixedUint32
	minAckDelayMSDraft10                           fixedUint62
	ackDelayExponent                               fixedUint32
	maxUDPPayloadSize                              fixedUint62
	maxDatagramFrameSize                           fixedUint62
	activeConnectionIDLimit                        fixedUint62
	receivedOriginalDestinationConnectionID        *connectionID
	initialSourceConnectionIDToSend                *connectionID
	receivedInitialSourceConnectionID              *connectionID
	receivedRetrySourceConnectionID                *connectionID
	receivedCustomTransportParameters              parameterMap
	discardLengthToSend                            int32
	discardLengthReceived                          int32
	receivedGoogleHandshakeMessage                 []byte
	receivedDebuggingSNI                           []byte
	sconePacketInterval                            time.Duration
	parseSconePackets                              bool
	reliableStreamReset                            bool
}

func NewQuicConfig() QuicConfig {
	var config QuicConfig
	config.setDefaults()
	return config
}

func (c *QuicConfig) SetMaxUndecryptablePackets(packets int) {
	c.maxUndecryptablePackets = packets
}

func (c *QuicConfig) setConnectionOptionsToSend(connectionOptions []uint32) {
	c.connectionOptions.setSendValues(connectionOptions)
}

func (c *QuicConfig) AddConnectionOptionsToSend(connectionOptions []uint32) {
	if c.connectionOptions.sendValues == nil {
		c.setConnectionOptionsToSend(connectionOptions)
		return
	}
	existingConnectionOptions := c.connectionOptions.sendValues
	connectionOptionsToSend := make([]uint32, 0, len(existingConnectionOptions)+len(connectionOptions))
	connectionOptionsToSend = append(connectionOptionsToSend, existingConnectionOptions...)
	connectionOptionsToSend = append(connectionOptionsToSend, connectionOptions...)
	c.setConnectionOptionsToSend(connectionOptionsToSend)
}

func (c *QuicConfig) SetIdleNetworkTimeout(idleNetworkTimeout time.Duration) {
	if idleNetworkTimeout.Microseconds() <= 0 {
		return
	}
	c.maxIdleTimeoutToSend = idleNetworkTimeout
}

func (c *QuicConfig) idleNetworkTimeout() time.Duration {
	// Received values are positive. Zero denotes a missing optional value.
	if c.receivedMaxIdleTimeout == 0 {
		return c.maxIdleTimeoutToSend
	}
	return c.receivedMaxIdleTimeout
}

func (c *QuicConfig) SetInitialRoundTripTimeUSToSend(rtt uint64) {
	c.initialRoundTripTimeUS.setSendValue(rtt)
}

func (c *QuicConfig) SetInitialStreamFlowControlWindowToSend(windowBytes uint64) {
	if windowBytes < minimumFlowControlSendWindow {
		windowBytes = minimumFlowControlSendWindow
	}
	c.initialStreamFlowControlWindowBytes.setSendValue(windowBytes)
}

func (c *QuicConfig) getInitialMaxStreamDataBytesIncomingBidirectionalToSend() uint64 {
	if c.initialMaxStreamDataBytesIncomingBidirectional.hasSendValue {
		return c.initialMaxStreamDataBytesIncomingBidirectional.sendValue
	}
	return c.initialStreamFlowControlWindowBytes.sendValue
}

func (c *QuicConfig) getInitialMaxStreamDataBytesOutgoingBidirectionalToSend() uint64 {
	if c.initialMaxStreamDataBytesOutgoingBidirectional.hasSendValue {
		return c.initialMaxStreamDataBytesOutgoingBidirectional.sendValue
	}
	return c.initialStreamFlowControlWindowBytes.sendValue
}

func (c *QuicConfig) getInitialMaxStreamDataBytesUnidirectionalToSend() uint64 {
	if c.initialMaxStreamDataBytesUnidirectional.hasSendValue {
		return c.initialMaxStreamDataBytesUnidirectional.sendValue
	}
	return c.initialStreamFlowControlWindowBytes.sendValue
}

func (c *QuicConfig) SetInitialSessionFlowControlWindowToSend(windowBytes uint64) {
	if windowBytes < minimumFlowControlSendWindow {
		windowBytes = minimumFlowControlSendWindow
	}
	c.initialSessionFlowControlWindowBytes.setSendValue(windowBytes)
}

func (c *QuicConfig) setDefaults() {
	c.SetIdleNetworkTimeout(maximumIdleTimeout)
	c.maxBidirectionalStreams.setSendValue(defaultMaxStreamsPerConnection)
	c.maxUnidirectionalStreams.setSendValue(defaultMaxStreamsPerConnection)
	c.maxTimeBeforeCryptoHandshake = maxTimeForCryptoHandshake
	c.maxIdleTimeBeforeCryptoHandshake = initialIdleTimeout
	c.maxUndecryptablePackets = defaultMaxUndecryptablePackets
	c.SetInitialStreamFlowControlWindowToSend(minimumFlowControlSendWindow)
	c.SetInitialSessionFlowControlWindowToSend(minimumFlowControlSendWindow)
	c.maxAckDelayMS.setSendValue(uint32(getDefaultDelayedAckTimeMS()))
	c.ackDelayExponent.setSendValue(defaultAckDelayExponent)
	c.maxUDPPayloadSize.setSendValue(maxIncomingPacketSize)
	c.maxDatagramFrameSize.setSendValue(maxAcceptedDatagramFrameSize)
	c.discardLengthToSend = -1
	c.discardLengthReceived = -1
	c.reliableStreamReset = false
	c.sconePacketInterval = 0
	c.parseSconePackets = false
}

func (c *QuicConfig) fillTransportParameters(params *transportParameters) bool {
	// Original destination ID, reset tokens, preferred addresses and retry
	// source IDs are server-only. This client sends no custom parameters.
	params.maxIdleTimeoutMS.value = uint64(c.maxIdleTimeoutToSend / time.Millisecond)
	params.maxUDPPayloadSize.value = c.maxUDPPayloadSize.sendValue
	params.maxDatagramFrameSize.value = c.maxDatagramFrameSize.sendValue
	params.initialMaxData.value = c.initialSessionFlowControlWindowBytes.sendValue
	params.initialMaxStreamDataBidiLocal.value = c.getInitialMaxStreamDataBytesOutgoingBidirectionalToSend()
	params.initialMaxStreamDataBidiRemote.value = c.getInitialMaxStreamDataBytesIncomingBidirectionalToSend()
	params.initialMaxStreamDataUni.value = c.getInitialMaxStreamDataBytesUnidirectionalToSend()
	params.initialMaxStreamsBidi.value = uint64(c.maxBidirectionalStreams.sendValue)
	params.initialMaxStreamsUni.value = uint64(c.maxUnidirectionalStreams.sendValue)
	params.maxAckDelay.value = uint64(c.maxAckDelayMS.sendValue)
	if c.minAckDelayMSDraft10.hasSendValue {
		delay := c.minAckDelayMSDraft10.sendValue * numMicrosPerMilli
		params.minAckDelayUSDraft10 = &delay
	}
	params.ackDelayExponent.value = uint64(c.ackDelayExponent.sendValue)
	params.disableActiveMigration = c.connectionMigrationDisabled.hasSendValue && c.connectionMigrationDisabled.sendValue != 0
	if c.activeConnectionIDLimit.hasSendValue {
		params.activeConnectionIDLimit.value = c.activeConnectionIDLimit.sendValue
	}
	if c.initialSourceConnectionIDToSend != nil {
		id := *c.initialSourceConnectionIDToSend
		params.initialSourceConnectionID = &id
	}
	if c.initialRoundTripTimeUS.hasSendValue {
		params.initialRoundTripTimeUS.value = c.initialRoundTripTimeUS.sendValue
	}
	if len(c.connectionOptions.sendValues) != 0 {
		params.googleConnectionOptions = append([]uint32(nil), c.connectionOptions.sendValues...)
	}
	params.discardLength = c.discardLengthToSend
	params.reliableStreamReset = c.reliableStreamReset
	params.customParameters = nil
	params.sconeSupported = c.parseSconePackets
	return true
}

// The input can also belong to a cached resumption state. Apply each
// received value independently without changing the parsed parameters.
func (c *QuicConfig) processTransportParameters(params *transportParameters, isResumption bool) (QuicErrorCode, string) {
	if !isResumption && params.originalDestinationConnectionID != nil {
		id := *params.originalDestinationConnectionID
		c.receivedOriginalDestinationConnectionID = &id
	}
	if params.maxIdleTimeoutMS.value > 0 &&
		params.maxIdleTimeoutMS.value < uint64(c.maxIdleTimeoutToSend/time.Millisecond) {
		c.receivedMaxIdleTimeout = time.Duration(params.maxIdleTimeoutMS.value) * time.Millisecond
	}
	if !isResumption && len(params.statelessResetToken) != 0 {
		if len(params.statelessResetToken) != statelessResetTokenLength {
			return qInternalError, "Bad stateless reset token length"
		}
		c.receivedStatelessResetToken = bytes.Clone(params.statelessResetToken)
	}
	if params.maxUDPPayloadSize.isValid() {
		c.maxUDPPayloadSize.setReceivedValue(params.maxUDPPayloadSize.value)
	}
	if params.maxDatagramFrameSize.isValid() {
		c.maxDatagramFrameSize.setReceivedValue(params.maxDatagramFrameSize.value)
	}
	c.initialSessionFlowControlWindowBytes.setReceivedValue(params.initialMaxData.value)
	c.maxBidirectionalStreams.setReceivedValue(uint32(min(params.initialMaxStreamsBidi.value, maxQuicStreamCount)))
	c.maxUnidirectionalStreams.setReceivedValue(uint32(min(params.initialMaxStreamsUni.value, maxQuicStreamCount)))
	// LOCAL and REMOTE refer to the endpoint which sent these parameters.
	c.initialMaxStreamDataBytesIncomingBidirectional.setReceivedValue(params.initialMaxStreamDataBidiLocal.value)
	c.initialMaxStreamDataBytesOutgoingBidirectional.setReceivedValue(params.initialMaxStreamDataBidiRemote.value)
	c.initialMaxStreamDataBytesUnidirectional.setReceivedValue(params.initialMaxStreamDataUni.value)
	if !isResumption {
		c.maxAckDelayMS.setReceivedValue(uint32(params.maxAckDelay.value))
		if params.ackDelayExponent.isValid() {
			c.ackDelayExponent.setReceivedValue(uint32(params.ackDelayExponent.value))
		}
		// Save the advertised addresses without dialing them. The datagram
		// connection belongs to the host and has a fixed peer.
		if pref := params.preferredAddress; pref != nil {
			if pref.ipv6Port != 0 {
				c.receivedAlternateServerAddressIPv6 = netip.AddrPortFrom(netip.AddrFrom16(pref.ipv6Address), pref.ipv6Port)
			}
			if pref.ipv4Port != 0 {
				c.receivedAlternateServerAddressIPv4 = netip.AddrPortFrom(netip.AddrFrom4(pref.ipv4Address), pref.ipv4Port)
			}
			if !pref.connectionID.isEmpty() {
				c.preferredAddressConnectionIDAndToken = &connectionIDAndToken{pref.connectionID, pref.statelessResetToken}
			}
		}
		if delay := params.minAckDelayUSDraft10; delay != nil {
			if *delay > params.maxAckDelay.value*numMicrosPerMilli {
				return qProtocolViolation, "MinAckDelay is greater than MaxAckDelay."
			}
			c.minAckDelayMSDraft10.setReceivedValue(*delay / numMicrosPerMilli)
		}
	}
	if params.disableActiveMigration {
		c.connectionMigrationDisabled.setReceivedValue(1)
	}
	c.activeConnectionIDLimit.setReceivedValue(params.activeConnectionIDLimit.value)
	if !isResumption {
		if params.initialSourceConnectionID != nil {
			id := *params.initialSourceConnectionID
			c.receivedInitialSourceConnectionID = &id
		}
		if params.retrySourceConnectionID != nil {
			id := *params.retrySourceConnectionID
			c.receivedRetrySourceConnectionID = &id
		}
	}
	if params.initialRoundTripTimeUS.value > 0 {
		c.initialRoundTripTimeUS.setReceivedValue(params.initialRoundTripTimeUS.value)
	}
	if params.googleConnectionOptions != nil {
		c.connectionOptions.setReceivedValues(params.googleConnectionOptions)
	}
	if params.googleHandshakeMessage != nil {
		c.receivedGoogleHandshakeMessage = bytes.Clone(params.googleHandshakeMessage)
	}
	if params.debuggingSNI != nil {
		c.receivedDebuggingSNI = bytes.Clone(params.debuggingSNI)
	}
	c.receivedCustomTransportParameters = nil
	if len(params.customParameters) != 0 {
		c.receivedCustomTransportParameters = make(parameterMap, len(params.customParameters))
		for id, data := range params.customParameters {
			c.receivedCustomTransportParameters[id] = bytes.Clone(data)
		}
	}
	c.discardLengthReceived = params.discardLength
	if c.reliableStreamReset {
		c.reliableStreamReset = params.reliableStreamReset
	}
	if !params.sconeSupported {
		c.sconePacketInterval = 0
	}
	if !isResumption {
		c.negotiated = true
	}
	return qNoError, ""
}
