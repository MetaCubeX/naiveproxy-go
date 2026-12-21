// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/transport_parameters.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"net/netip"
	"strings"
)

func (p *integerParameter) toString(forUseInList bool) string {
	if forUseInList && p.value == p.defaultValue {
		return ""
	}
	var b strings.Builder
	if forUseInList {
		b.WriteByte(' ')
	}
	fmt.Fprintf(&b, "%s %d", transportParameterIDToString(p.paramID), p.value)
	if !p.isValid() {
		b.WriteString(" (Invalid)")
	}
	return b.String()
}

func (a *preferredAddress) String() string {
	ipv4 := netip.AddrPortFrom(netip.AddrFrom4(a.ipv4Address), a.ipv4Port)
	ipv6 := netip.AddrPortFrom(netip.AddrFrom16(a.ipv6Address), a.ipv6Port)
	return fmt.Sprintf("[%s %s connection_id %s stateless_reset_token %x]", ipv4, ipv6, a.connectionID, a.statelessResetToken)
}

func (v *versionInformation) String() string {
	result := "[chosen_version " + quicVersionLabelToString(v.chosenVersion)
	if len(v.otherVersions) > 0 {
		result += " other_versions " + quicVersionLabelVectorToString(v.otherVersions, ",", len(v.otherVersions))
	}
	return result + "]"
}

// TransportParameters::ToString appears in errors sent to the peer when
// one or more integer parameters are outside their allowed ranges.
func (p *transportParameters) String() string {
	var b strings.Builder
	if p.perspective == IsServer {
		b.WriteString("[Server")
	} else {
		b.WriteString("[Client")
	}
	if p.versionInformation != nil {
		fmt.Fprintf(&b, " %s", p.versionInformation)
	}
	if p.originalDestinationConnectionID != nil {
		fmt.Fprintf(&b, " %s %s", transportParameterIDToString(kOriginalDestinationConnectionID), p.originalDestinationConnectionID)
	}
	b.WriteString(p.maxIdleTimeoutMS.toString(true))
	if len(p.statelessResetToken) > 0 {
		fmt.Fprintf(&b, " %s %x", transportParameterIDToString(kStatelessResetToken), p.statelessResetToken)
	}
	b.WriteString(p.maxUDPPayloadSize.toString(true))
	b.WriteString(p.initialMaxData.toString(true))
	b.WriteString(p.initialMaxStreamDataBidiLocal.toString(true))
	b.WriteString(p.initialMaxStreamDataBidiRemote.toString(true))
	b.WriteString(p.initialMaxStreamDataUni.toString(true))
	b.WriteString(p.initialMaxStreamsBidi.toString(true))
	b.WriteString(p.initialMaxStreamsUni.toString(true))
	b.WriteString(p.ackDelayExponent.toString(true))
	b.WriteString(p.maxAckDelay.toString(true))
	if p.minAckDelayUSDraft10 != nil {
		fmt.Fprintf(&b, " %s %d", transportParameterIDToString(kMinAckDelayDraft10), *p.minAckDelayUSDraft10)
	}
	if p.disableActiveMigration {
		b.WriteString(" " + transportParameterIDToString(kDisableActiveMigration))
	}
	if p.reliableStreamReset {
		b.WriteString(" " + transportParameterIDToString(kReliableStreamReset))
	}
	if p.sconeSupported {
		b.WriteString(" " + transportParameterIDToString(kSconeSupported))
	}
	if p.preferredAddress != nil {
		fmt.Fprintf(&b, " %s %s", transportParameterIDToString(kPreferredAddress), p.preferredAddress)
	}
	b.WriteString(p.activeConnectionIDLimit.toString(true))
	if p.initialSourceConnectionID != nil {
		fmt.Fprintf(&b, " %s %s", transportParameterIDToString(kInitialSourceConnectionID), p.initialSourceConnectionID)
	}
	if p.retrySourceConnectionID != nil {
		fmt.Fprintf(&b, " %s %s", transportParameterIDToString(kRetrySourceConnectionID), p.retrySourceConnectionID)
	}
	b.WriteString(p.maxDatagramFrameSize.toString(true))
	if p.discardLength >= 0 {
		fmt.Fprintf(&b, " %s length: %d", transportParameterIDToString(kDiscard), p.discardLength)
	}
	if p.googleHandshakeMessage != nil {
		fmt.Fprintf(&b, " %s length: %d", transportParameterIDToString(kGoogleHandshakeMessage), len(p.googleHandshakeMessage))
	}
	if p.debuggingSNI != nil {
		fmt.Fprintf(&b, " %s value: %s", transportParameterIDToString(kDebuggingSNI), p.debuggingSNI)
	}
	b.WriteString(p.initialRoundTripTimeUS.toString(true))
	if p.googleConnectionOptions != nil {
		fmt.Fprintf(&b, " %s ", transportParameterIDToString(kGoogleConnectionOptions))
		for i, option := range p.googleConnectionOptions {
			if i != 0 {
				b.WriteByte(',')
			}
			b.WriteString(quicTagToString(option))
		}
	}
	for id, value := range p.customParameters {
		fmt.Fprintf(&b, " 0x%x=", uint32(id))
		const maxPrintableLength = 32
		if len(value) <= maxPrintableLength {
			fmt.Fprintf(&b, "%x", value)
		} else {
			fmt.Fprintf(&b, "%x...(length %d)", value[:maxPrintableLength], len(value))
		}
	}
	b.WriteByte(']')
	return b.String()
}
