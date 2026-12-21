// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/transport_parameters.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"errors"
	"fmt"
	"sort"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

func obfuscateSNI(input []byte) []byte {
	obfuscationKey := [...]byte{0x42, 0x7b, 0x40, 0x63, 0x11, 0x2a, 0x6f, 0x05, 0x58, 0x1f, 0x7f, 0x33, 0x32, 0x4d, 0x64, 0x16}
	output := bytes.Clone(input)
	for i := range output {
		output[i] ^= obfuscationKey[i%len(obfuscationKey)]
	}
	return output
}

// TransportParameterId and ParameterMap from transport_parameters.h.
// Keep the k-prefixed wire IDs distinct from QuicConfig defaults.
type transportParameterID uint64
type parameterMap map[transportParameterID][]byte

const (
	kOriginalDestinationConnectionID transportParameterID = 0
	kMaxIdleTimeout                  transportParameterID = 1
	kStatelessResetToken             transportParameterID = 2
	kMaxPacketSize                   transportParameterID = 3
	kInitialMaxData                  transportParameterID = 4
	kInitialMaxStreamDataBidiLocal   transportParameterID = 5
	kInitialMaxStreamDataBidiRemote  transportParameterID = 6
	kInitialMaxStreamDataUni         transportParameterID = 7
	kInitialMaxStreamsBidi           transportParameterID = 8
	kInitialMaxStreamsUni            transportParameterID = 9
	kAckDelayExponent                transportParameterID = 0xa
	kMaxAckDelay                     transportParameterID = 0xb
	kDisableActiveMigration          transportParameterID = 0xc
	kPreferredAddress                transportParameterID = 0xd
	kActiveConnectionIDLimit         transportParameterID = 0xe
	kInitialSourceConnectionID       transportParameterID = 0xf
	kRetrySourceConnectionID         transportParameterID = 0x10
	kMaxDatagramFrameSize            transportParameterID = 0x20
	kDiscard                         transportParameterID = 0x173e
	kSconeSupported                  transportParameterID = 0x219e
	kGoogleHandshakeMessage          transportParameterID = 0x26ab
	kDebuggingSNI                    transportParameterID = 0x219bbcd0
	kInitialRoundTripTime            transportParameterID = 0x3127
	kGoogleConnectionOptions         transportParameterID = 0x3128
	kMinAckDelayDraft10              transportParameterID = 0xff04de1b
	kVersionInformation              transportParameterID = 0x11
	kReliableStreamReset             transportParameterID = 0x17f7586d2cb571
)

const (
	reservedVersionMask                          = 0x0f0f0f0f
	reservedVersionBits                          = 0x0a0a0a0a
	minMaxPacketSizeTransportParam               = 1200
	maxAckDelayExponentTransportParam            = 20
	defaultAckDelayExponentTransportParam        = 3
	maxMaxAckDelayTransportParam                 = 16383
	defaultMaxAckDelayTransportParam             = 25
	minActiveConnectionIDLimitTransportParam     = 2
	defaultActiveConnectionIDLimitTransportParam = 2
)

func transportParameterIDToString(paramID transportParameterID) string {
	switch paramID {
	case kOriginalDestinationConnectionID:
		return "original_destination_connection_id"
	case kMaxIdleTimeout:
		return "max_idle_timeout"
	case kStatelessResetToken:
		return "stateless_reset_token"
	case kMaxPacketSize:
		return "max_udp_payload_size"
	case kInitialMaxData:
		return "initial_max_data"
	case kInitialMaxStreamDataBidiLocal:
		return "initial_max_stream_data_bidi_local"
	case kInitialMaxStreamDataBidiRemote:
		return "initial_max_stream_data_bidi_remote"
	case kInitialMaxStreamDataUni:
		return "initial_max_stream_data_uni"
	case kInitialMaxStreamsBidi:
		return "initial_max_streams_bidi"
	case kInitialMaxStreamsUni:
		return "initial_max_streams_uni"
	case kAckDelayExponent:
		return "ack_delay_exponent"
	case kMaxAckDelay:
		return "max_ack_delay"
	case kDisableActiveMigration:
		return "disable_active_migration"
	case kPreferredAddress:
		return "preferred_address"
	case kActiveConnectionIDLimit:
		return "active_connection_id_limit"
	case kInitialSourceConnectionID:
		return "initial_source_connection_id"
	case kRetrySourceConnectionID:
		return "retry_source_connection_id"
	case kMaxDatagramFrameSize:
		return "max_datagram_frame_size"
	case kDiscard:
		return "discard"
	case kSconeSupported:
		return "scone_supported"
	case kGoogleHandshakeMessage:
		return "google_handshake_message"
	case kDebuggingSNI:
		return "debugging_sni"
	case kInitialRoundTripTime:
		return "initial_round_trip_time"
	case kGoogleConnectionOptions:
		return "google_connection_options"
	case kMinAckDelayDraft10:
		return "min_ack_delay_us"
	case kVersionInformation:
		return "version_information"
	case kReliableStreamReset:
		return "reliable_stream_reset"
	}
	return fmt.Sprintf("Unknown(%d)", paramID)
}

func writeIntegerTLV(writer *dataWriter, id transportParameterID, value uint64) bool {
	if !writer.WriteVarInt62(uint64(id)) {
		return false
	}
	valueLength := common.GetVarInt62Len(value)
	if !writer.WriteVarInt62(uint64(valueLength)) {
		return false
	}
	if !writer.WriteVarInt62WithForcedLength(value, valueLength) {
		return false
	}
	return true
}

func readIntegerValue(reader *dataReader, paramID transportParameterID, value *uint64) error {
	if !reader.ReadVarInt62(value) {
		return fmt.Errorf("Failed to parse value %s", transportParameterIDToString(paramID))
	}
	if !reader.IsDoneReading() {
		return fmt.Errorf("Received unexpected %d bytes after parsing %s", reader.BytesRemaining(), transportParameterIDToString(paramID))
	}
	return nil
}

func transportParameterIDIsKnown(paramID transportParameterID) bool {
	switch paramID {
	case kOriginalDestinationConnectionID, kMaxIdleTimeout, kStatelessResetToken, kMaxPacketSize,
		kInitialMaxData, kInitialMaxStreamDataBidiLocal, kInitialMaxStreamDataBidiRemote,
		kInitialMaxStreamDataUni, kInitialMaxStreamsBidi, kInitialMaxStreamsUni, kAckDelayExponent,
		kMaxAckDelay, kDisableActiveMigration, kPreferredAddress, kActiveConnectionIDLimit,
		kInitialSourceConnectionID, kRetrySourceConnectionID, kMaxDatagramFrameSize, kDiscard,
		kSconeSupported, kGoogleHandshakeMessage, kDebuggingSNI, kInitialRoundTripTime,
		kGoogleConnectionOptions, kMinAckDelayDraft10, kReliableStreamReset, kVersionInformation:
		return true
	}
	return false
}

type integerParameter struct {
	paramID      transportParameterID
	value        uint64
	defaultValue uint64
	minValue     uint64
	maxValue     uint64
	hasBeenRead  bool
}

func newBoundedIntegerParameter(paramID transportParameterID, defaultValue, minValue, maxValue uint64) integerParameter {
	return integerParameter{
		paramID:      paramID,
		value:        defaultValue,
		defaultValue: defaultValue,
		minValue:     minValue,
		maxValue:     maxValue,
	}
}

func newIntegerParameter(paramID transportParameterID) integerParameter {
	return newBoundedIntegerParameter(paramID, 0, 0, maxVarInt)
}

func (p *integerParameter) isValid() bool {
	return p.minValue <= p.value && p.value <= p.maxValue
}

func (p *integerParameter) write(writer *dataWriter) bool {
	if p.value == p.defaultValue {
		return true
	}
	return writeIntegerTLV(writer, p.paramID, p.value)
}

func (p *integerParameter) read(reader *dataReader) error {
	if p.hasBeenRead {
		return fmt.Errorf("Received a second %s", transportParameterIDToString(p.paramID))
	}
	p.hasBeenRead = true
	return readIntegerValue(reader, p.paramID, &p.value)
}

// Fixed-size arrays enforce the address family and reset token length
// checks in TransportParameters::AreValid by construction.
type preferredAddress struct {
	ipv4Address         [4]byte
	ipv4Port            uint16
	ipv6Address         [16]byte
	ipv6Port            uint16
	connectionID        connectionID
	statelessResetToken [statelessResetTokenLength]byte
}

func (a *preferredAddress) equal(rhs *preferredAddress) bool {
	return a.ipv4Address == rhs.ipv4Address && a.ipv4Port == rhs.ipv4Port &&
		a.ipv6Address == rhs.ipv6Address && a.ipv6Port == rhs.ipv6Port &&
		a.connectionID == rhs.connectionID && a.statelessResetToken == rhs.statelessResetToken
}

type versionInformation struct {
	chosenVersion uint32
	otherVersions []uint32
}

func (v *versionInformation) equal(other *versionInformation) bool {
	return v == other || v != nil && other != nil && v.chosenVersion == other.chosenVersion && equalList(v.otherVersions, other.otherVersions)
}

type transportParameters struct {
	versionInformation              *versionInformation
	originalDestinationConnectionID *connectionID
	maxIdleTimeoutMS                integerParameter
	statelessResetToken             []byte
	maxUDPPayloadSize               integerParameter
	initialMaxData                  integerParameter
	initialMaxStreamDataBidiLocal   integerParameter
	initialMaxStreamDataBidiRemote  integerParameter
	initialMaxStreamDataUni         integerParameter
	initialMaxStreamsBidi           integerParameter
	initialMaxStreamsUni            integerParameter
	ackDelayExponent                integerParameter
	maxAckDelay                     integerParameter
	minAckDelayUSDraft10            *uint64
	preferredAddress                *preferredAddress
	activeConnectionIDLimit         integerParameter
	initialSourceConnectionID       *connectionID
	retrySourceConnectionID         *connectionID
	maxDatagramFrameSize            integerParameter
	sconeSupported                  bool
	initialRoundTripTimeUS          integerParameter
	googleHandshakeMessage          []byte
	discardLength                   int32
	perspective                     Perspective
	disableActiveMigration          bool
	reliableStreamReset             bool
	debuggingSNI                    []byte
	googleConnectionOptions         []uint32
	customParameters                parameterMap
}

func newTransportParameters(perspective Perspective) *transportParameters {
	return &transportParameters{
		perspective:                    perspective,
		maxIdleTimeoutMS:               newIntegerParameter(kMaxIdleTimeout),
		maxUDPPayloadSize:              newBoundedIntegerParameter(kMaxPacketSize, defaultMaxPacketSizeTransportParam, minMaxPacketSizeTransportParam, maxVarInt),
		initialMaxData:                 newIntegerParameter(kInitialMaxData),
		initialMaxStreamDataBidiLocal:  newIntegerParameter(kInitialMaxStreamDataBidiLocal),
		initialMaxStreamDataBidiRemote: newIntegerParameter(kInitialMaxStreamDataBidiRemote),
		initialMaxStreamDataUni:        newIntegerParameter(kInitialMaxStreamDataUni),
		initialMaxStreamsBidi:          newIntegerParameter(kInitialMaxStreamsBidi),
		initialMaxStreamsUni:           newIntegerParameter(kInitialMaxStreamsUni),
		ackDelayExponent:               newBoundedIntegerParameter(kAckDelayExponent, defaultAckDelayExponentTransportParam, 0, maxAckDelayExponentTransportParam),
		maxAckDelay:                    newBoundedIntegerParameter(kMaxAckDelay, defaultMaxAckDelayTransportParam, 0, maxMaxAckDelayTransportParam),
		activeConnectionIDLimit:        newBoundedIntegerParameter(kActiveConnectionIDLimit, defaultActiveConnectionIDLimitTransportParam, minActiveConnectionIDLimitTransportParam, maxVarInt),
		maxDatagramFrameSize:           newIntegerParameter(kMaxDatagramFrameSize),
		initialRoundTripTimeUS:         newIntegerParameter(kInitialRoundTripTime),
		discardLength:                  -1,
	}
}

// Clone mirrors TransportParameters' copy constructor. The session cache
// owns the parameters independently of both the connection and its caller.
func (p *transportParameters) Clone() qcrypto.TransportParameters {
	out := &transportParameters{
		versionInformation:              cloneOptional(p.versionInformation),
		originalDestinationConnectionID: cloneOptional(p.originalDestinationConnectionID),
		maxIdleTimeoutMS:                p.maxIdleTimeoutMS,
		statelessResetToken:             bytes.Clone(p.statelessResetToken),
		maxUDPPayloadSize:               p.maxUDPPayloadSize,
		initialMaxData:                  p.initialMaxData,
		initialMaxStreamDataBidiLocal:   p.initialMaxStreamDataBidiLocal,
		initialMaxStreamDataBidiRemote:  p.initialMaxStreamDataBidiRemote,
		initialMaxStreamDataUni:         p.initialMaxStreamDataUni,
		initialMaxStreamsBidi:           p.initialMaxStreamsBidi,
		initialMaxStreamsUni:            p.initialMaxStreamsUni,
		ackDelayExponent:                p.ackDelayExponent,
		maxAckDelay:                     p.maxAckDelay,
		minAckDelayUSDraft10:            cloneOptional(p.minAckDelayUSDraft10),
		activeConnectionIDLimit:         p.activeConnectionIDLimit,
		initialSourceConnectionID:       cloneOptional(p.initialSourceConnectionID),
		retrySourceConnectionID:         cloneOptional(p.retrySourceConnectionID),
		maxDatagramFrameSize:            p.maxDatagramFrameSize,
		sconeSupported:                  p.sconeSupported,
		initialRoundTripTimeUS:          p.initialRoundTripTimeUS,
		googleHandshakeMessage:          bytes.Clone(p.googleHandshakeMessage),
		discardLength:                   p.discardLength,
		perspective:                     p.perspective,
		disableActiveMigration:          p.disableActiveMigration,
		reliableStreamReset:             p.reliableStreamReset,
		debuggingSNI:                    bytes.Clone(p.debuggingSNI),
	}
	if v := out.versionInformation; v != nil {
		v.otherVersions = append([]uint32(nil), v.otherVersions...)
	}
	if p.googleConnectionOptions != nil {
		out.googleConnectionOptions = append([]uint32{}, p.googleConnectionOptions...)
	}
	if p.customParameters != nil {
		out.customParameters = make(parameterMap, len(p.customParameters))
		for id, value := range p.customParameters {
			out.customParameters[id] = bytes.Clone(value)
		}
	}
	out.preferredAddress = cloneOptional(p.preferredAddress)
	return out
}

// Equal compares decoded parameter values, including implicit defaults,
// independently of wire order or integer encoding length.
func (p *transportParameters) Equal(other qcrypto.TransportParameters) bool {
	rhs, ok := other.(*transportParameters)
	if !ok || rhs == nil {
		return false
	}
	if !(p.perspective == rhs.perspective && p.versionInformation.equal(rhs.versionInformation) &&
		equalOptional(p.originalDestinationConnectionID, rhs.originalDestinationConnectionID) &&
		p.maxIdleTimeoutMS.value == rhs.maxIdleTimeoutMS.value &&
		bytes.Equal(p.statelessResetToken, rhs.statelessResetToken) &&
		p.maxUDPPayloadSize.value == rhs.maxUDPPayloadSize.value &&
		p.initialMaxData.value == rhs.initialMaxData.value &&
		p.initialMaxStreamDataBidiLocal.value == rhs.initialMaxStreamDataBidiLocal.value &&
		p.initialMaxStreamDataBidiRemote.value == rhs.initialMaxStreamDataBidiRemote.value &&
		p.initialMaxStreamDataUni.value == rhs.initialMaxStreamDataUni.value &&
		p.initialMaxStreamsBidi.value == rhs.initialMaxStreamsBidi.value &&
		p.initialMaxStreamsUni.value == rhs.initialMaxStreamsUni.value &&
		p.ackDelayExponent.value == rhs.ackDelayExponent.value &&
		p.maxAckDelay.value == rhs.maxAckDelay.value &&
		equalOptional(p.minAckDelayUSDraft10, rhs.minAckDelayUSDraft10) &&
		p.disableActiveMigration == rhs.disableActiveMigration &&
		p.activeConnectionIDLimit.value == rhs.activeConnectionIDLimit.value &&
		equalOptional(p.initialSourceConnectionID, rhs.initialSourceConnectionID) &&
		equalOptional(p.retrySourceConnectionID, rhs.retrySourceConnectionID) &&
		p.maxDatagramFrameSize.value == rhs.maxDatagramFrameSize.value &&
		p.reliableStreamReset == rhs.reliableStreamReset &&
		p.sconeSupported == rhs.sconeSupported &&
		p.initialRoundTripTimeUS.value == rhs.initialRoundTripTimeUS.value &&
		p.discardLength == rhs.discardLength &&
		equalOptionalList(p.googleHandshakeMessage, rhs.googleHandshakeMessage) &&
		equalOptionalList(p.debuggingSNI, rhs.debuggingSNI) &&
		equalOptionalList(p.googleConnectionOptions, rhs.googleConnectionOptions) &&
		equalCustomParameters(p.customParameters, rhs.customParameters)) {
		return false
	}
	if (p.preferredAddress == nil && rhs.preferredAddress != nil) ||
		(p.preferredAddress != nil && rhs.preferredAddress == nil) {
		return false
	}
	if p.preferredAddress != nil && rhs.preferredAddress != nil && !p.preferredAddress.equal(rhs.preferredAddress) {
		return false
	}
	return true
}

func (p *transportParameters) areValid() error {
	if p.perspective == IsClient && len(p.statelessResetToken) != 0 {
		return errors.New("Client cannot send stateless reset token")
	}
	if p.perspective == IsClient && p.originalDestinationConnectionID != nil {
		return errors.New("Client cannot send original_destination_connection_id")
	}
	if n := len(p.statelessResetToken); n != 0 && n != statelessResetTokenLength {
		return fmt.Errorf("Stateless reset token has bad length %d", n)
	}
	if p.perspective == IsClient && p.preferredAddress != nil {
		return errors.New("Client cannot send preferred address")
	}
	if p.perspective == IsClient && p.retrySourceConnectionID != nil {
		return errors.New("Client cannot send retry_source_connection_id")
	}
	for id := range p.customParameters {
		if transportParameterIDIsKnown(id) {
			return fmt.Errorf("Using custom_parameters with known ID %s is not allowed", transportParameterIDToString(id))
		}
	}
	if p.perspective == IsServer && p.googleHandshakeMessage != nil {
		return errors.New("Server cannot send google_handshake_message")
	}
	if p.perspective == IsServer && p.debuggingSNI != nil {
		return errors.New("Server cannot send debugging_sni")
	}
	if p.perspective == IsServer && p.initialRoundTripTimeUS.value > 0 {
		return errors.New("Server cannot send initial round trip time")
	}
	if p.minAckDelayUSDraft10 != nil && *p.minAckDelayUSDraft10 > p.maxAckDelay.value*numMicrosPerMilli {
		return errors.New("min_ack_delay cannot be larger than max_ack_delay")
	}
	if p.versionInformation != nil {
		chosenVersion := p.versionInformation.chosenVersion
		otherVersions := p.versionInformation.otherVersions
		if chosenVersion == 0 {
			return errors.New("Invalid chosen version")
		}
		if p.perspective == IsClient {
			found := false
			for _, other := range otherVersions {
				if other == chosenVersion {
					found = true
					break
				}
			}
			if !found {
				return errors.New("Client chosen version not in other versions")
			}
		}
	}
	ok := p.maxIdleTimeoutMS.isValid() && p.maxUDPPayloadSize.isValid() && p.initialMaxData.isValid() &&
		p.initialMaxStreamDataBidiLocal.isValid() && p.initialMaxStreamDataBidiRemote.isValid() &&
		p.initialMaxStreamDataUni.isValid() && p.initialMaxStreamsBidi.isValid() && p.initialMaxStreamsUni.isValid() &&
		p.ackDelayExponent.isValid() && p.maxAckDelay.isValid() && p.activeConnectionIDLimit.isValid() &&
		p.maxDatagramFrameSize.isValid() && p.initialRoundTripTimeUS.isValid()
	if !ok {
		return errors.New("Invalid transport parameters " + p.String())
	}
	return nil
}

var knownParameterIDs = [...]transportParameterID{
	kOriginalDestinationConnectionID,
	kMaxIdleTimeout,
	kStatelessResetToken,
	kMaxPacketSize,
	kInitialMaxData,
	kInitialMaxStreamDataBidiLocal,
	kInitialMaxStreamDataBidiRemote,
	kInitialMaxStreamDataUni,
	kInitialMaxStreamsBidi,
	kInitialMaxStreamsUni,
	kAckDelayExponent,
	kMaxAckDelay,
	kMinAckDelayDraft10,
	kActiveConnectionIDLimit,
	kMaxDatagramFrameSize,
	kReliableStreamReset,
	kDiscard,
	kSconeSupported,
	kGoogleHandshakeMessage,
	kDebuggingSNI,
	kInitialRoundTripTime,
	kDisableActiveMigration,
	kPreferredAddress,
	kInitialSourceConnectionID,
	kRetrySourceConnectionID,
	kGoogleConnectionOptions,
	kVersionInformation,
}

func serializeTransportParameters(in *transportParameters, random *quicheRandom) ([]byte, error) {
	if err := in.areValid(); err != nil {
		return nil, err
	}

	customParameters := make(parameterMap, len(in.customParameters)+1)
	for id, value := range in.customParameters {
		if id%31 == 27 {
			return nil, errors.New("quic: custom_parameters cannot contain a GREASE ID")
		}
		customParameters[id] = value
	}

	const (
		maxGreaseLength                 = 16
		typeAndValueLength              = 2 * 8
		integerParameterLength          = typeAndValueLength + 8
		statelessResetParameterLength   = typeAndValueLength + statelessResetTokenLength
		connectionIDParameterLength     = typeAndValueLength + 255
		preferredAddressParameterLength = typeAndValueLength + 4 + 2 + // IPv4 address and port
			16 + 1 + // IPv6 address and connection ID length
			255 + statelessResetTokenLength

		// Keep one term per transport parameter, in the order used by QUICHE.
		knownTransportParamLength = connectionIDParameterLength + // original_destination_connection_id
			integerParameterLength + // max_idle_timeout
			statelessResetParameterLength + // stateless_reset_token
			integerParameterLength + // max_udp_payload_size
			integerParameterLength + // initial_max_data
			integerParameterLength + // initial_max_stream_data_bidi_local
			integerParameterLength + // initial_max_stream_data_bidi_remote
			integerParameterLength + // initial_max_stream_data_uni
			integerParameterLength + // initial_max_streams_bidi
			integerParameterLength + // initial_max_streams_uni
			integerParameterLength + // ack_delay_exponent
			integerParameterLength + // max_ack_delay
			integerParameterLength + // min_ack_delay_us_draft10
			typeAndValueLength + // disable_active_migration
			preferredAddressParameterLength + // preferred_address
			integerParameterLength + // active_connection_id_limit
			connectionIDParameterLength + // initial_source_connection_id
			connectionIDParameterLength + // retry_source_connection_id
			integerParameterLength + // max_datagram_frame_size
			typeAndValueLength + // reliable_stream_reset
			typeAndValueLength + // scone_supported
			integerParameterLength + // initial_round_trip_time_us
			typeAndValueLength + // discard
			typeAndValueLength + // google_handshake_message
			typeAndValueLength + // debugging_sni
			typeAndValueLength + // google_connection_options
			typeAndValueLength // version_information
	)
	parameterIDs := make([]transportParameterID, len(knownParameterIDs), len(knownParameterIDs)+len(customParameters)+1)
	copy(parameterIDs, knownParameterIDs[:])

	maxTransportParamLength := knownTransportParamLength
	if in.googleConnectionOptions != nil {
		maxTransportParamLength += len(in.googleConnectionOptions) * 4
	}
	if in.versionInformation != nil {
		maxTransportParamLength += 4 + (len(in.versionInformation.otherVersions)+1)*4
	}
	if in.discardLength >= 0 {
		maxTransportParamLength += int(in.discardLength)
	}
	if in.googleHandshakeMessage != nil {
		maxTransportParamLength += len(in.googleHandshakeMessage)
	}
	if in.debuggingSNI != nil {
		maxTransportParamLength += len(in.debuggingSNI)
	}

	greaseID64, err := random.randUint64()
	if err != nil {
		return nil, err
	}
	greaseID64 %= (1 << 62) - 31
	greaseID64 = (greaseID64/31)*31 + 27
	greaseID := transportParameterID(greaseID64)
	greaseLength, err := random.randUint64()
	if err != nil {
		return nil, err
	}
	greaseLength %= maxGreaseLength
	var greaseContents [maxGreaseLength]byte
	if err := random.randBytes(greaseContents[:greaseLength]); err != nil {
		return nil, err
	}
	customParameters[greaseID] = greaseContents[:greaseLength]

	for id, value := range customParameters {
		maxTransportParamLength += typeAndValueLength + len(value)
		parameterIDs = append(parameterIDs, id)
	}
	// Neither flat_hash_map nor Go maps specify iteration order. Keep the
	// input to the shuffle reproducible when a test supplies a fixed RNG.
	extras := parameterIDs[len(knownParameterIDs):]
	if len(extras) > 1 {
		sort.Slice(extras, func(i, j int) bool { return extras[i] < extras[j] })
	}
	for i := len(parameterIDs) - 1; i > 0; i-- {
		j := int(random.insecureRandUint64() % uint64(i+1))
		parameterIDs[i], parameterIDs[j] = parameterIDs[j], parameterIDs[i]
	}

	writer := newWriter(make([]byte, maxTransportParamLength))
	for _, parameterID := range parameterIDs {
		writeError := func() error {
			return fmt.Errorf("quic: failed to write %s", transportParameterIDToString(parameterID))
		}
		switch parameterID {
		case kOriginalDestinationConnectionID:
			if in.originalDestinationConnectionID != nil {
				originalDestinationConnectionID := *in.originalDestinationConnectionID
				if !writer.WriteVarInt62(uint64(kOriginalDestinationConnectionID)) ||
					!writer.WriteStringPieceVarInt62([]byte(originalDestinationConnectionID)) {
					return nil, writeError()
				}
			}
		case kMaxIdleTimeout:
			if !in.maxIdleTimeoutMS.write(&writer) {
				return nil, writeError()
			}
		case kStatelessResetToken:
			if len(in.statelessResetToken) != 0 {
				if !writer.WriteVarInt62(uint64(kStatelessResetToken)) ||
					!writer.WriteStringPieceVarInt62(in.statelessResetToken) {
					return nil, writeError()
				}
			}
		case kMaxPacketSize:
			if !in.maxUDPPayloadSize.write(&writer) {
				return nil, writeError()
			}
		case kInitialMaxData:
			if !in.initialMaxData.write(&writer) {
				return nil, writeError()
			}
		case kInitialMaxStreamDataBidiLocal:
			if !in.initialMaxStreamDataBidiLocal.write(&writer) {
				return nil, writeError()
			}
		case kInitialMaxStreamDataBidiRemote:
			if !in.initialMaxStreamDataBidiRemote.write(&writer) {
				return nil, writeError()
			}
		case kInitialMaxStreamDataUni:
			if !in.initialMaxStreamDataUni.write(&writer) {
				return nil, writeError()
			}
		case kInitialMaxStreamsBidi:
			if !in.initialMaxStreamsBidi.write(&writer) {
				return nil, writeError()
			}
		case kInitialMaxStreamsUni:
			if !in.initialMaxStreamsUni.write(&writer) {
				return nil, writeError()
			}
		case kAckDelayExponent:
			if !in.ackDelayExponent.write(&writer) {
				return nil, writeError()
			}
		case kMaxAckDelay:
			if !in.maxAckDelay.write(&writer) {
				return nil, writeError()
			}
		case kMinAckDelayDraft10:
			if in.minAckDelayUSDraft10 == nil {
				break
			}
			if !writeIntegerTLV(&writer, parameterID, *in.minAckDelayUSDraft10) {
				return nil, writeError()
			}
		case kActiveConnectionIDLimit:
			if !in.activeConnectionIDLimit.write(&writer) {
				return nil, writeError()
			}
		case kMaxDatagramFrameSize:
			if !in.maxDatagramFrameSize.write(&writer) {
				return nil, writeError()
			}
		case kDiscard:
			if in.discardLength >= 0 {
				discardData := make([]byte, in.discardLength)
				if !writer.WriteVarInt62(uint64(kDiscard)) ||
					!writer.WriteStringPieceVarInt62(discardData) {
					return nil, writeError()
				}
			}
		case kGoogleHandshakeMessage:
			if in.googleHandshakeMessage != nil {
				if !writer.WriteVarInt62(uint64(kGoogleHandshakeMessage)) ||
					!writer.WriteStringPieceVarInt62(in.googleHandshakeMessage) {
					return nil, writeError()
				}
			}
		case kDebuggingSNI:
			if in.debuggingSNI != nil {
				obfuscatedSNI := obfuscateSNI(in.debuggingSNI)
				if !writer.WriteVarInt62(uint64(kDebuggingSNI)) ||
					!writer.WriteStringPieceVarInt62(obfuscatedSNI) {
					return nil, writeError()
				}
			}
		case kInitialRoundTripTime:
			if !in.initialRoundTripTimeUS.write(&writer) {
				return nil, writeError()
			}
		case kDisableActiveMigration:
			if in.disableActiveMigration {
				if !writer.WriteVarInt62(uint64(kDisableActiveMigration)) ||
					!writer.WriteVarInt62(0) {
					return nil, writeError()
				}
			}
		case kReliableStreamReset:
			if in.reliableStreamReset {
				if !writer.WriteVarInt62(uint64(kReliableStreamReset)) ||
					!writer.WriteVarInt62(0) {
					return nil, writeError()
				}
			}
		case kSconeSupported:
			if in.sconeSupported {
				if !writer.WriteVarInt62(uint64(kSconeSupported)) ||
					!writer.WriteVarInt62(0) {
					return nil, writeError()
				}
			}
		case kPreferredAddress:
			if in.preferredAddress != nil {
				v4AddressBytes := in.preferredAddress.ipv4Address[:]
				v6AddressBytes := in.preferredAddress.ipv6Address[:]
				preferredAddressLength := uint64(len(v4AddressBytes) + 2 + // IPv4 port
					len(v6AddressBytes) + 2 + // IPv6 port
					1 + // connection ID length
					len(in.preferredAddress.connectionID) +
					len(in.preferredAddress.statelessResetToken))
				if !writer.WriteVarInt62(uint64(kPreferredAddress)) ||
					!writer.WriteVarInt62(preferredAddressLength) ||
					!writer.WriteBytes(v4AddressBytes) ||
					!writer.WriteUInt16(in.preferredAddress.ipv4Port) ||
					!writer.WriteBytes(v6AddressBytes) ||
					!writer.WriteUInt16(in.preferredAddress.ipv6Port) ||
					!writer.writeLengthPrefixedConnectionID(in.preferredAddress.connectionID) ||
					!writer.WriteBytes(in.preferredAddress.statelessResetToken[:]) {
					return nil, writeError()
				}
			}
		case kInitialSourceConnectionID:
			if in.initialSourceConnectionID != nil {
				initialSourceConnectionID := *in.initialSourceConnectionID
				if !writer.WriteVarInt62(uint64(kInitialSourceConnectionID)) ||
					!writer.WriteStringPieceVarInt62([]byte(initialSourceConnectionID)) {
					return nil, writeError()
				}
			}
		case kRetrySourceConnectionID:
			if in.retrySourceConnectionID != nil {
				retrySourceConnectionID := *in.retrySourceConnectionID
				if !writer.WriteVarInt62(uint64(kRetrySourceConnectionID)) ||
					!writer.WriteStringPieceVarInt62([]byte(retrySourceConnectionID)) {
					return nil, writeError()
				}
			}
		case kGoogleConnectionOptions:
			if in.googleConnectionOptions != nil {
				connectionOptionsLength := uint64(len(in.googleConnectionOptions)) * 4
				if !writer.WriteVarInt62(uint64(kGoogleConnectionOptions)) ||
					!writer.WriteVarInt62(connectionOptionsLength) {
					return nil, writeError()
				}
				for _, connectionOption := range in.googleConnectionOptions {
					if !writer.WriteTag(connectionOption) {
						return nil, writeError()
					}
				}
			}
		case kVersionInformation:
			if in.versionInformation == nil {
				break
			}
			otherVersions := make([]uint32, len(in.versionInformation.otherVersions), len(in.versionInformation.otherVersions)+1)
			copy(otherVersions, in.versionInformation.otherVersions)
			greaseIndex := int(random.insecureRandUint64() % uint64(len(otherVersions)+1))
			versionLabel, err := createRandomVersionLabelForNegotiation(random.secure)
			if err != nil {
				return nil, err
			}
			otherVersions = append(otherVersions, 0)
			copy(otherVersions[greaseIndex+1:], otherVersions[greaseIndex:])
			otherVersions[greaseIndex] = versionLabel
			versionInformationLength := 4 + 4*uint64(len(otherVersions))
			if !writer.WriteVarInt62(uint64(kVersionInformation)) ||
				!writer.WriteVarInt62(versionInformationLength) ||
				!writer.WriteUInt32(in.versionInformation.chosenVersion) {
				return nil, writeError()
			}
			for _, versionLabel := range otherVersions {
				if !writer.WriteUInt32(versionLabel) {
					return nil, writeError()
				}
			}
		default:
			value, ok := customParameters[parameterID]
			if !ok {
				return nil, fmt.Errorf("quic: unknown parameter %d", parameterID)
			}
			if !writer.WriteVarInt62(uint64(parameterID)) || !writer.WriteStringPieceVarInt62(value) {
				return nil, writeError()
			}
		}
	}
	return writer.Data(), nil
}

// ParseTransportParameters decodes a wire image sent by the specified peer.
func ParseTransportParameters(perspective Perspective, in []byte) (*transportParameters, error) {
	out := newTransportParameters(perspective)
	reader := newReader(in)
	for !reader.IsDoneReading() {
		var paramID64 uint64
		if !reader.ReadVarInt62(&paramID64) {
			return nil, errors.New("Failed to parse transport parameter ID")
		}
		paramID := transportParameterID(paramID64)
		var value []byte
		if !reader.ReadStringPieceVarInt62(&value) {
			return nil, fmt.Errorf("Failed to read length and value of transport parameter %s", transportParameterIDToString(paramID))
		}
		valueReader := newReader(value)
		var parseErr error
		switch paramID {
		case kOriginalDestinationConnectionID:
			if out.originalDestinationConnectionID != nil {
				return nil, errors.New("Received a second original_destination_connection_id")
			}
			connectionIDLength := valueReader.BytesRemaining()
			if !isConnectionIDLengthValidForVersion(connectionIDLength, supportedQuicVersionForProxying) {
				return nil, fmt.Errorf("Received original_destination_connection_id of invalid length %d", connectionIDLength)
			}
			var originalDestinationConnectionID connectionID
			if !valueReader.readConnectionID(&originalDestinationConnectionID, uint8(connectionIDLength)) {
				return nil, errors.New("Failed to read original_destination_connection_id")
			}
			out.originalDestinationConnectionID = &originalDestinationConnectionID
		case kMaxIdleTimeout:
			parseErr = out.maxIdleTimeoutMS.read(&valueReader)
		case kStatelessResetToken:
			if len(out.statelessResetToken) != 0 {
				return nil, errors.New("Received a second stateless_reset_token")
			}
			statelessResetToken := valueReader.ReadRemainingPayload()
			if len(statelessResetToken) != statelessResetTokenLength {
				return nil, fmt.Errorf("Received stateless_reset_token of invalid length %d", len(statelessResetToken))
			}
			out.statelessResetToken = bytes.Clone(statelessResetToken)
		case kMaxPacketSize:
			parseErr = out.maxUDPPayloadSize.read(&valueReader)
		case kInitialMaxData:
			parseErr = out.initialMaxData.read(&valueReader)
		case kInitialMaxStreamDataBidiLocal:
			parseErr = out.initialMaxStreamDataBidiLocal.read(&valueReader)
		case kInitialMaxStreamDataBidiRemote:
			parseErr = out.initialMaxStreamDataBidiRemote.read(&valueReader)
		case kInitialMaxStreamDataUni:
			parseErr = out.initialMaxStreamDataUni.read(&valueReader)
		case kInitialMaxStreamsBidi:
			parseErr = out.initialMaxStreamsBidi.read(&valueReader)
		case kInitialMaxStreamsUni:
			parseErr = out.initialMaxStreamsUni.read(&valueReader)
		case kAckDelayExponent:
			parseErr = out.ackDelayExponent.read(&valueReader)
		case kMaxAckDelay:
			parseErr = out.maxAckDelay.read(&valueReader)
		case kDisableActiveMigration:
			if out.disableActiveMigration {
				return nil, errors.New("Received a second disable_active_migration")
			}
			out.disableActiveMigration = true
		case kPreferredAddress:
			var preferredAddress preferredAddress
			if !valueReader.ReadBytes(preferredAddress.ipv4Address[:]) ||
				!valueReader.ReadUInt16(&preferredAddress.ipv4Port) ||
				!valueReader.ReadBytes(preferredAddress.ipv6Address[:]) ||
				!valueReader.ReadUInt16(&preferredAddress.ipv6Port) ||
				!valueReader.readLengthPrefixedConnectionID(&preferredAddress.connectionID) ||
				!valueReader.ReadBytes(preferredAddress.statelessResetToken[:]) {
				return nil, errors.New("Failed to read preferred_address")
			}
			if !isConnectionIDValidForVersion(preferredAddress.connectionID, supportedQuicVersionForProxying) {
				return nil, errors.New("Received invalid preferred_address connection ID " + preferredAddress.String())
			}
			out.preferredAddress = &preferredAddress
		case kActiveConnectionIDLimit:
			parseErr = out.activeConnectionIDLimit.read(&valueReader)
		case kInitialSourceConnectionID:
			if out.initialSourceConnectionID != nil {
				return nil, errors.New("Received a second initial_source_connection_id")
			}
			connectionIDLength := valueReader.BytesRemaining()
			if !isConnectionIDLengthValidForVersion(connectionIDLength, supportedQuicVersionForProxying) {
				return nil, fmt.Errorf("Received initial_source_connection_id of invalid length %d", connectionIDLength)
			}
			var initialSourceConnectionID connectionID
			if !valueReader.readConnectionID(&initialSourceConnectionID, uint8(connectionIDLength)) {
				return nil, errors.New("Failed to read initial_source_connection_id")
			}
			out.initialSourceConnectionID = &initialSourceConnectionID
		case kRetrySourceConnectionID:
			if out.retrySourceConnectionID != nil {
				return nil, errors.New("Received a second retry_source_connection_id")
			}
			connectionIDLength := valueReader.BytesRemaining()
			if !isConnectionIDLengthValidForVersion(connectionIDLength, supportedQuicVersionForProxying) {
				return nil, fmt.Errorf("Received retry_source_connection_id of invalid length %d", connectionIDLength)
			}
			var retrySourceConnectionID connectionID
			if !valueReader.readConnectionID(&retrySourceConnectionID, uint8(connectionIDLength)) {
				return nil, errors.New("Failed to read retry_source_connection_id")
			}
			out.retrySourceConnectionID = &retrySourceConnectionID
		case kMaxDatagramFrameSize:
			parseErr = out.maxDatagramFrameSize.read(&valueReader)
		case kDiscard:
			out.discardLength = int32(len(valueReader.ReadRemainingPayload()))
		case kGoogleHandshakeMessage:
			if out.googleHandshakeMessage != nil {
				return nil, errors.New("Received a second google_handshake_message")
			}
			out.googleHandshakeMessage = bytes.Clone(valueReader.ReadRemainingPayload())
		case kDebuggingSNI:
			if out.debuggingSNI != nil {
				return nil, errors.New("Received a second debugging_sni")
			}
			out.debuggingSNI = obfuscateSNI(valueReader.ReadRemainingPayload())
		case kInitialRoundTripTime:
			parseErr = out.initialRoundTripTimeUS.read(&valueReader)
		case kReliableStreamReset:
			if out.reliableStreamReset {
				return nil, errors.New("Received a second reliable_stream_reset")
			}
			out.reliableStreamReset = true
		case kSconeSupported:
			if out.sconeSupported {
				return nil, errors.New("Received a second scone_supported")
			}
			out.sconeSupported = true
		case kGoogleConnectionOptions:
			if out.googleConnectionOptions != nil {
				return nil, errors.New("Received a second google_connection_options")
			}
			out.googleConnectionOptions = make([]uint32, 0, valueReader.BytesRemaining()/4)
			for !valueReader.IsDoneReading() {
				var connectionOption uint32
				if !valueReader.ReadTag(&connectionOption) {
					return nil, errors.New("Failed to read a google_connection_options")
				}
				out.googleConnectionOptions = append(out.googleConnectionOptions, connectionOption)
			}
		case kVersionInformation:
			if out.versionInformation != nil {
				return nil, errors.New("Received a second version_information")
			}
			out.versionInformation = new(versionInformation)
			if !valueReader.ReadUInt32(&out.versionInformation.chosenVersion) {
				return nil, errors.New("Failed to read chosen version")
			}
			for !valueReader.IsDoneReading() {
				var otherVersion uint32
				if !valueReader.ReadUInt32(&otherVersion) {
					return nil, errors.New("Failed to parse other version")
				}
				out.versionInformation.otherVersions = append(out.versionInformation.otherVersions, otherVersion)
			}
		case kMinAckDelayDraft10:
			if out.minAckDelayUSDraft10 != nil {
				return nil, errors.New("Received a second min_ack_delay_us_draft10")
			}
			var delayValue uint64
			parseErr = readIntegerValue(&valueReader, kMinAckDelayDraft10, &delayValue)
			if parseErr != nil {
				return nil, parseErr
			}
			out.minAckDelayUSDraft10 = &delayValue
		default:
			if _, ok := out.customParameters[paramID]; ok {
				return nil, fmt.Errorf("Received a second unknown parameter%s", transportParameterIDToString(paramID))
			}
			if out.customParameters == nil {
				out.customParameters = make(parameterMap)
			}
			out.customParameters[paramID] = bytes.Clone(valueReader.ReadRemainingPayload())
		}
		if parseErr != nil {
			return nil, parseErr
		}
		if !valueReader.IsDoneReading() {
			return nil, fmt.Errorf("Received unexpected %d bytes after parsing %s", valueReader.BytesRemaining(), transportParameterIDToString(paramID))
		}
	}
	if err := out.areValid(); err != nil {
		return nil, err
	}
	return out, nil
}

func degreaseTransportParameters(parameters *transportParameters) {
	for id := range parameters.customParameters {
		if id%31 == 27 {
			delete(parameters.customParameters, id)
		}
	}
	if v := parameters.versionInformation; v != nil {
		cleanVersions := make([]uint32, 0, len(v.otherVersions))
		for _, version := range v.otherVersions {
			if version&reservedVersionMask != reservedVersionBits {
				cleanVersions = append(cleanVersions, version)
			}
		}
		v.otherVersions = cleanVersions
	}
}

// Go pointers, slices and maps model the value semantics of std::optional,
// std::vector and the custom parameter map. A present, empty optional
// must remain distinguishable from an absent parameter.
func cloneOptional[T any](src *T) *T {
	if src == nil {
		return nil
	}
	v := *src
	return &v
}

func equalOptional[T comparable](a, b *T) bool { return a == b || a != nil && b != nil && *a == *b }

func equalList[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	for i, x := range a {
		if x != b[i] {
			return false
		}
	}
	return true
}

func equalOptionalList[T comparable](a, b []T) bool {
	return (a == nil) == (b == nil) && equalList(a, b)
}

func equalCustomParameters(a, b parameterMap) bool {
	if len(a) != len(b) {
		return false
	}
	for id, value := range a {
		if other, ok := b[id]; !ok || !bytes.Equal(value, other) {
			return false
		}
	}
	return true
}
