package core

import (
	"errors"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"net"
	"testing"
	"time"
)

func TestConfigSendTransportParameters(t *testing.T) {
	c := initializeQuicConfig()
	c.setIdleNetworkTimeout(0)
	c.setIdleNetworkTimeout(-time.Second)
	c.setIdleNetworkTimeout(time.Nanosecond)
	if c.idleNetworkTimeout() != idleConnectionTimeout {
		t.Fatal(c.idleNetworkTimeout())
	}
	c.setInitialStreamFlowControlWindowToSend(1)
	c.setInitialSessionFlowControlWindowToSend(0)
	c.initialMaxStreamDataBytesOutgoingBidirectional.setSendValue(maxVarInt + 1)
	c.initialMaxStreamDataBytesIncomingBidirectional.setSendValue(0)
	c.initialRoundTripTimeUS.setSendValue(77)
	c.minAckDelayMSDraft10.setSendValue(10)
	c.connectionMigrationDisabled.setSendValue(1)
	c.activeConnectionIDLimit.setSendValue(3)
	params := newTransportParameters(false)
	c.fillTransportParameters(params)
	if params.initialMaxStreamDataBidiLocal.value != maxVarInt || params.initialMaxStreamDataBidiRemote.value != 0 ||
		params.initialMaxStreamDataUni.value != minimumFlowControlSendWindow || params.initialMaxData.value != minimumFlowControlSendWindow {
		t.Fatal("directional send window defaults and overrides", params)
	}
	if params.minAckDelayUSDraft10 == nil || *params.minAckDelayUSDraft10 != 10000 || !params.disableActiveMigration ||
		params.activeConnectionIDLimit.value != 3 || params.initialRoundTripTimeUS.value != 77 || params.initialSourceConnectionID != nil {
		t.Fatal(params)
	}
}

func TestConfigReceiveTransportParameters(t *testing.T) {
	c := initializeQuicConfig()
	original, initialID, retry := connectionID("original"), connectionID("initial"), connectionID("retry")
	delay := uint64(12345)
	p := newTransportParameters(true)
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
	if err := c.processTransportParameters(p, true); err != nil {
		t.Fatal(err)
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
	if err := c.processTransportParameters(p, false); err != nil {
		t.Fatal(err)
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
	c := initializeQuicConfig()
	if c.discardLengthReceived != -1 || c.discardLengthToSend != -1 {
		t.Fatal("default discard length")
	}
	c.sconePacketInterval = time.Second
	c.parseSconePackets = true
	c.discardLengthToSend = 7
	out := newTransportParameters(false)
	c.fillTransportParameters(out)
	if out.discardLength != 7 || !out.sconeSupported {
		t.Fatal("outgoing extension parameters", out)
	}
	p := newTransportParameters(true)
	p.preferredAddress = &preferredAddress{ipv6Address: [16]byte{15: 1}, ipv6Port: 443, ipv4Address: [4]byte{192, 0, 2, 1}, ipv4Port: 8443}
	p.googleConnectionOptions = []uint32{1, 2}
	p.customParameters = map[uint64][]byte{1234: {3}}
	p.sconeSupported = true
	p.discardLength = 123
	if err := c.processTransportParameters(p, true); err != nil {
		t.Fatal(err)
	}
	p.googleConnectionOptions[0] = 5
	p.customParameters[1234][0] = 6
	if c.receivedConnectionOptions[0] != 1 || c.receivedCustomTransportParameters[1234][0] != 3 || c.discardLengthReceived != 123 || c.sconePacketInterval != time.Second {
		t.Fatal("resumed peer parameters", c)
	}
	if c.receivedAlternateServerAddressIPv6.IsValid() || c.receivedAlternateServerAddressIPv4.IsValid() {
		t.Fatal("resumed preferred address")
	}
	p.customParameters = nil
	p.googleConnectionOptions = nil
	p.sconeSupported = false
	p.discardLength = -1
	if err := c.processTransportParameters(p, false); err != nil {
		t.Fatal(err)
	}
	if c.receivedAlternateServerAddressIPv6.String() != "[::1]:443" || c.receivedAlternateServerAddressIPv4.String() != "192.0.2.1:8443" || c.preferredAddressConnectionIDAndToken != nil {
		t.Fatal("preferred address independent of CID", c)
	}
	if c.receivedConnectionOptions[0] != 1 || len(c.receivedCustomTransportParameters) != 0 || c.discardLengthReceived != -1 || c.sconePacketInterval != 0 {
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
		maxPacket       int
		datagram, limit uint64
	}{
		{&net.UDPAddr{IP: net.ParseIP("192.0.2.8"), Port: 4500}, "192.0.2.1:8443", 1250, 1200, 1200},
		{&net.UDPAddr{IP: net.ParseIP("2001:db8::8"), Port: 4500}, "[2001:db8::1]:443", 1230, 1 << 32, 65535},
		{literalUDPEndpoint("[::ffff:192.0.2.8]:4500"), "[2001:db8::1]:443", 1230, 1200, 1200},
	} {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		s, err := newSession(a, nil, quic.SessionKey{}, false, testClientConfig())
		if err != nil {
			t.Fatal(err)
		}
		s.local = tc.local
		s.adjustPacketLengthForLocalAddress(s.local)
		if got := s.maxPacketLength(); got != tc.maxPacket {
			t.Errorf("local %s: maximum packet length %d, want %d", s.local, got, tc.maxPacket)
		}
		if err := s.processUDPPacket([]byte{0}, s.stats.start, s.stats.start); err != nil {
			t.Fatal(err)
		}
		p := newTransportParameters(true)
		p.initialSourceConnectionID = &s.packetCreator.serverConnectionID
		p.originalDestinationConnectionID = &s.packetCreator.serverConnectionID
		p.disableActiveMigration = true
		p.maxDatagramFrameSize.value = tc.datagram
		p.preferredAddress = &preferredAddress{
			ipv4Address: [4]byte{192, 0, 2, 1}, ipv4Port: 8443,
			ipv6Address: [16]byte{0x20, 1, 0xd, 0xb8, 15: 1}, ipv6Port: 443,
			connectionID: "alternate",
		}
		if err := s.processTransportParameters(p, false); err != nil {
			t.Fatal(err)
		}
		if err := s.setFromConfig(s.config()); err != nil {
			t.Fatal(err)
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
	s, err := newSession(local, nil, quic.SessionKey{}, false, testClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	if len(s.peerIssuedCIDManager.activeConnectionIDData) != 1 || s.peerIssuedCIDManager.activeConnectionIDData[0].connectionID != s.packetCreator.serverConnectionID || s.peerIssuedCIDManager.activeConnectionIDLimit != minNumOfActiveConnectionIDs {
		t.Fatal("initial server connection ID was not registered")
	}
	s.lowestPacketSentInCurrentKeyPhase = 1
	s.lastReceivedPacketInfo.decryptedLevel = application
	s.sentPacketManager.unackedPackets.largestAckedPackets[applicationData] = 1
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
	p := newTransportParameters(true)
	p.initialSourceConnectionID = &s.packetCreator.serverConnectionID
	p.originalDestinationConnectionID = s.originalDestinationConnectionID
	p.maxAckDelay.value = 42
	p.ackDelayExponent.value = 5
	p.preferredAddress = &preferredAddress{connectionID: "alternate"}
	if err := s.processTransportParameters(p, false); err != nil {
		t.Fatal(err)
	}
	if err := s.setFromConfig(s.config()); err != nil {
		t.Fatal(err)
	}
	if len(s.peerIssuedCIDManager.activeConnectionIDData) != 1 || &s.peerIssuedCIDManager.activeConnectionIDData[0] != initialID || len(s.peerIssuedCIDManager.unusedConnectionIDData) != 1 || s.peerIssuedCIDManager.unusedConnectionIDData[0].sequenceNumber != 1 {
		t.Fatal("negotiation reset the CID manager", s.peerIssuedCIDManager)
	}
	if !s.isKeyUpdateAllowed() || !s.framer.supportKeyUpdateForConnection ||
		s.sentPacketManager.peerMaxAckDelay != 42*time.Millisecond || s.framer.peerAckDelayExponent != 5 {
		t.Fatal("post-negotiation state")
	}
	s.replaceInitialServerConnectionID("")
	s.config().receivedInitialSourceConnectionID = &s.packetCreator.serverConnectionID
	err = s.setFromConfig(s.config())
	var close *ConnectionError
	if !errors.As(err, &close) || close.internal != qProtocolViolation || close.Reason != "Receives NEW_CONNECTION_ID while peer uses zero length connection ID" {
		t.Fatal("accepted preferred address with zero-length server CID", err)
	}
}
