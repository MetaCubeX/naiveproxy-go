package core

import (
	"errors"
	"net"
	"testing"
	"time"
)

// Supply explicit receive limits for transport fixtures. The real client
// gets its configuration from net/quic.initializeQuicConfig.
func testQuicConfig() QuicConfig {
	c := NewQuicConfig()
	c.SetIdleNetworkTimeout(30 * time.Second)
	c.SetMaxUndecryptablePackets(100)
	c.SetInitialSessionFlowControlWindowToSend(15 << 20)
	c.SetInitialStreamFlowControlWindowToSend(6 << 20)
	return c
}

func TestConfigSendTransportParameters(t *testing.T) {
	c := testQuicConfig()
	c.SetIdleNetworkTimeout(0)
	c.SetIdleNetworkTimeout(-time.Second)
	c.SetIdleNetworkTimeout(time.Nanosecond)
	if c.idleNetworkTimeout() != 30*time.Second {
		t.Fatal(c.idleNetworkTimeout())
	}
	c.SetInitialStreamFlowControlWindowToSend(1)
	c.SetInitialSessionFlowControlWindowToSend(0)
	c.initialMaxStreamDataBytesOutgoingBidirectional.setSendValue(maxVarInt + 1)
	c.initialMaxStreamDataBytesIncomingBidirectional.setSendValue(0)
	c.initialRoundTripTimeUS.setSendValue(77)
	c.minAckDelayMSDraft10.setSendValue(10)
	c.connectionMigrationDisabled.setSendValue(1)
	c.activeConnectionIDLimit.setSendValue(3)
	params := newTransportParameters(IsClient)
	if !c.fillTransportParameters(params) {
		t.Fatal("failed to fill transport parameters")
	}
	if params.initialMaxStreamDataBidiLocal.value != maxVarInt || params.initialMaxStreamDataBidiRemote.value != 0 ||
		params.initialMaxStreamDataUni.value != minimumFlowControlSendWindow || params.initialMaxData.value != minimumFlowControlSendWindow {
		t.Fatal("directional send window defaults and overrides", params)
	}
	if params.minAckDelayUSDraft10 == nil || *params.minAckDelayUSDraft10 != 10000 || !params.disableActiveMigration ||
		params.activeConnectionIDLimit.value != 3 || params.initialRoundTripTimeUS.value != 77 || params.initialSourceConnectionID != nil {
		t.Fatal(params)
	}
}

func TestConfigInvalidTransportParameters(t *testing.T) {
	c := testQuicConfig()
	p := newTransportParameters(IsServer)
	p.statelessResetToken = []byte{1}
	if code, details := c.processTransportParameters(p, false); code != qInternalError || details != "Bad stateless reset token length" {
		t.Fatal(code, details)
	}
	p.statelessResetToken = nil
	delay := p.maxAckDelay.value*numMicrosPerMilli + 1
	p.minAckDelayUSDraft10 = &delay
	if code, details := c.processTransportParameters(p, false); code != qProtocolViolation || details != "MinAckDelay is greater than MaxAckDelay." {
		t.Fatal(code, details)
	}
	if c.negotiated || c.minAckDelayMSDraft10.hasReceiveValue {
		t.Fatal("invalid min_ack_delay applied")
	}
}

func TestConfigReceiveTransportParameters(t *testing.T) {
	c := testQuicConfig()
	original, initialID, retry := connectionID("original"), connectionID("initial"), connectionID("retry")
	delay := uint64(12345)
	p := newTransportParameters(IsServer)
	p.originalDestinationConnectionID = &original
	p.initialSourceConnectionID = &initialID
	p.retrySourceConnectionID = &retry
	p.maxIdleTimeoutMS.value = 3000
	p.statelessResetToken = make([]byte, statelessResetTokenLength)
	p.maxUDPPayloadSize.value = 1210
	p.initialMaxStreamsBidi.value = maxVarInt
	p.initialMaxStreamsUni.value = maxQuicStreamCount + 1
	p.initialMaxStreamDataBidiLocal.value = 11
	p.initialMaxStreamDataBidiRemote.value = 12
	p.initialMaxStreamDataUni.value = 13
	p.initialMaxData.value = 14
	p.maxAckDelay.value = 42
	p.ackDelayExponent.value = 5
	p.minAckDelayUSDraft10 = &delay
	p.preferredAddress = &preferredAddress{connectionID: "alternate"}
	if code, details := c.processTransportParameters(p, true); code != qNoError {
		t.Fatal(code, details)
	}
	if c.negotiated || c.maxAckDelayMS.hasReceiveValue || c.ackDelayExponent.hasReceiveValue ||
		c.minAckDelayMSDraft10.hasReceiveValue || c.receivedStatelessResetToken != nil || c.receivedOriginalDestinationConnectionID != nil ||
		c.receivedInitialSourceConnectionID != nil || c.receivedRetrySourceConnectionID != nil || c.preferredAddressConnectionIDAndToken != nil {
		t.Fatal("applied handshake-only parameters while resuming")
	}
	if c.idleNetworkTimeout() != 3*time.Second || c.maxUDPPayloadSize.receiveValue != 1210 ||
		c.maxBidirectionalStreams.receiveValue != maxQuicStreamCount || c.maxUnidirectionalStreams.receiveValue != maxQuicStreamCount ||
		c.initialMaxStreamDataBytesIncomingBidirectional.receiveValue != 11 || c.initialMaxStreamDataBytesOutgoingBidirectional.receiveValue != 12 ||
		c.initialMaxStreamDataBytesUnidirectional.receiveValue != 13 || c.initialSessionFlowControlWindowBytes.receiveValue != 14 {
		t.Fatal("resumed transport limits", c)
	}
	if p.initialMaxStreamsBidi.value != maxVarInt || p.initialMaxStreamsUni.value != maxQuicStreamCount+1 {
		t.Fatal("clamped the cached parameter in place")
	}
	p.maxIdleTimeoutMS.value = 0
	if code, details := c.processTransportParameters(p, false); code != qNoError {
		t.Fatal(code, details)
	}
	p.statelessResetToken[0] = 42
	p.preferredAddress.connectionID = "changed"
	original, initialID, retry = "x", "y", "z"
	if !c.negotiated || c.idleNetworkTimeout() != 3*time.Second || c.maxAckDelayMS.receiveValue != 42 || c.ackDelayExponent.receiveValue != 5 ||
		c.minAckDelayMSDraft10.receiveValue != 12 || len(c.receivedStatelessResetToken) != 16 || c.receivedStatelessResetToken[0] != 0 ||
		c.receivedOriginalDestinationConnectionID == nil || *c.receivedOriginalDestinationConnectionID != "original" ||
		c.receivedInitialSourceConnectionID == nil || *c.receivedInitialSourceConnectionID != "initial" ||
		c.receivedRetrySourceConnectionID == nil || *c.receivedRetrySourceConnectionID != "retry" ||
		c.preferredAddressConnectionIDAndToken == nil || c.preferredAddressConnectionIDAndToken.connectionID != "alternate" {
		t.Fatal("negotiated values", c)
	}
}

func TestConfigTransportParameterOwnership(t *testing.T) {
	c := testQuicConfig()
	if c.discardLengthReceived != -1 || c.discardLengthToSend != -1 {
		t.Fatal("default discard length")
	}
	c.sconePacketInterval = time.Second
	c.parseSconePackets = true
	c.discardLengthToSend = 7
	c.AddConnectionOptionsToSend(nil)
	if c.connectionOptions.sendValues == nil {
		t.Fatal("empty connection options were not set")
	}
	options := []uint32{3, 4}
	c.AddConnectionOptionsToSend(options)
	options[0] = 5
	out := newTransportParameters(IsClient)
	c.fillTransportParameters(out)
	if out.discardLength != 7 || !out.sconeSupported {
		t.Fatal("outgoing extension parameters", out)
	}
	if len(out.googleConnectionOptions) != 2 || out.googleConnectionOptions[0] != 3 {
		t.Fatal("outgoing connection options", out)
	}
	p := newTransportParameters(IsServer)
	p.preferredAddress = &preferredAddress{ipv6Address: [16]byte{15: 1}, ipv6Port: 443, ipv4Address: [4]byte{192, 0, 2, 1}, ipv4Port: 8443}
	p.googleConnectionOptions = []uint32{1, 2}
	p.customParameters = parameterMap{1234: {3}}
	p.sconeSupported = true
	p.discardLength = 123
	if code, details := c.processTransportParameters(p, true); code != qNoError {
		t.Fatal(code, details)
	}
	p.googleConnectionOptions[0] = 5
	p.customParameters[1234][0] = 6
	if c.connectionOptions.receiveValues[0] != 1 || c.receivedCustomTransportParameters[1234][0] != 3 || c.discardLengthReceived != 123 || c.sconePacketInterval != time.Second {
		t.Fatal("resumed peer parameters", c)
	}
	if c.receivedAlternateServerAddressIPv6.IsValid() || c.receivedAlternateServerAddressIPv4.IsValid() {
		t.Fatal("resumed preferred address")
	}
	p.customParameters = nil
	p.googleConnectionOptions = nil
	p.sconeSupported = false
	p.discardLength = -1
	if code, details := c.processTransportParameters(p, false); code != qNoError {
		t.Fatal(code, details)
	}
	if c.receivedAlternateServerAddressIPv6.String() != "[::1]:443" || c.receivedAlternateServerAddressIPv4.String() != "192.0.2.1:8443" || c.preferredAddressConnectionIDAndToken != nil {
		t.Fatal("preferred address independent of CID", c)
	}
	if c.connectionOptions.receiveValues[0] != 1 || len(c.receivedCustomTransportParameters) != 0 || c.discardLengthReceived != -1 || c.sconePacketInterval != 0 {
		t.Fatal("peer parameter replacement", c)
	}
}

// An injected socket may preserve an explicit IPv6 family on a mapped
// address. net.UDPAddr.String instead reports such an address as IPv4.
type literalUDPEndpoint string

func (addr literalUDPEndpoint) Network() string { return "udp" }
func (addr literalUDPEndpoint) String() string  { return string(addr) }

func TestReceivedPreferredAddressAndDatagramSize(t *testing.T) {
	for _, tc := range []struct {
		local           net.Addr
		preferred       string
		datagram, limit uint64
	}{
		{&net.UDPAddr{IP: net.ParseIP("192.0.2.8"), Port: 4500}, "192.0.2.1:8443", 1200, 1200},
		{&net.UDPAddr{IP: net.ParseIP("2001:db8::8"), Port: 4500}, "[2001:db8::1]:443", 1 << 32, 65535},
		{literalUDPEndpoint("[::ffff:192.0.2.8]:4500"), "[2001:db8::1]:443", 1200, 1200},
	} {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		s, err := newSession(a, nil, testServerID(443), false, testClientConfig())
		if err != nil {
			t.Fatal(err)
		}
		s.local = tc.local
		s.processUDPPacket(s.reader, []byte{0}, s.stats.start)
		if s.err != nil {
			t.Fatal(s.err)
		}
		p := newTransportParameters(IsServer)
		p.initialSourceConnectionID = &s.packetCreator.serverConnectionID
		p.originalDestinationConnectionID = &s.packetCreator.serverConnectionID
		p.disableActiveMigration = true
		p.maxDatagramFrameSize.value = tc.datagram
		p.preferredAddress = &preferredAddress{
			ipv4Address: [4]byte{192, 0, 2, 1}, ipv4Port: 8443,
			ipv6Address: [16]byte{0x20, 1, 0xd, 0xb8, 15: 1}, ipv6Port: 443,
			connectionID: "alternate",
		}
		if code, details := s.processTransportParameters(p, false); code != qNoError {
			t.Fatal(code, details)
		}
		s.setFromConfig(s.config())
		if s.err != nil {
			t.Fatal(s.err)
		}
		if !s.activeMigrationDisabled || s.receivedServerPreferredAddress.String() != tc.preferred ||
			s.packetCreator.maxDatagramFrameSize != tc.limit || s.reader.socket != a {
			t.Fatal("incorrect connection state", s.activeMigrationDisabled, s.receivedServerPreferredAddress, s.packetCreator.maxDatagramFrameSize)
		}
	}
}

func TestConfigConnectionIDAndKeyUpdateLifetime(t *testing.T) {
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	s, err := newSession(local, nil, testServerID(443), false, testClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	if len(s.peerIssuedCIDManager.activeConnectionIDData) != 1 || s.peerIssuedCIDManager.activeConnectionIDData[0].connectionID != s.packetCreator.serverConnectionID || s.peerIssuedCIDManager.activeConnectionIDLimit != minNumOfActiveConnectionIDs {
		t.Fatal("initial server connection ID was not registered")
	}
	s.lowestPacketSentInCurrentKeyPhase = 1
	s.lastReceivedPacketInfo.decryptedLevel = application
	s.sentPacketManager.unackedPackets.largestAckedPackets[applicationData] = 1
	if s.idleTimeoutConnectionCloseBehavior != sendConnectionClosePacket {
		t.Fatal("idle timeout must send CONNECTION_CLOSE during the handshake")
	}
	if s.isKeyUpdateAllowed() || s.framer.supportKeyUpdateForConnection {
		t.Fatal("key updates before negotiation")
	}
	originalID := s.packetCreator.serverConnectionID
	s.originalDestinationConnectionID = &originalID
	s.replaceInitialServerConnectionID("new")
	initialID := &s.peerIssuedCIDManager.activeConnectionIDData[0]
	if initialID.connectionID != "new" {
		t.Fatal(initialID)
	}
	p := newTransportParameters(IsServer)
	p.initialSourceConnectionID = &s.packetCreator.serverConnectionID
	p.originalDestinationConnectionID = s.originalDestinationConnectionID
	p.maxAckDelay.value = 42
	p.ackDelayExponent.value = 5
	p.preferredAddress = &preferredAddress{connectionID: "alternate"}
	if code, details := s.processTransportParameters(p, false); code != qNoError {
		t.Fatal(code, details)
	}
	s.setFromConfig(s.config())
	if s.err != nil {
		t.Fatal(s.err)
	}
	if len(s.peerIssuedCIDManager.activeConnectionIDData) != 1 || &s.peerIssuedCIDManager.activeConnectionIDData[0] != initialID || len(s.peerIssuedCIDManager.unusedConnectionIDData) != 1 || s.peerIssuedCIDManager.unusedConnectionIDData[0].sequenceNumber != 1 {
		t.Fatal("negotiation reset the CID manager", s.peerIssuedCIDManager)
	}
	if s.idleTimeoutConnectionCloseBehavior != silentClose {
		t.Fatal("idle timeout must be silent after negotiation")
	}
	if !s.isKeyUpdateAllowed() || !s.framer.supportKeyUpdateForConnection ||
		s.sentPacketManager.peerMaxAckDelay != 42*time.Millisecond || s.framer.peerAckDelayExponent != 5 {
		t.Fatal("post-negotiation state")
	}
	s.replaceInitialServerConnectionID("")
	s.config().receivedInitialSourceConnectionID = &s.packetCreator.serverConnectionID
	s.framer.currentFrameType = fCrypto
	s.setFromConfig(s.config())
	err = s.err
	var close *ConnectionError
	if !errors.As(err, &close) || close.internal != qProtocolViolation || close.FrameType != fCrypto || close.Reason != "Receives NEW_CONNECTION_ID while peer uses zero length connection ID" {
		t.Fatal("accepted preferred address with zero-length server CID", err)
	}
}
