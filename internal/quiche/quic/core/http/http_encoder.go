// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/http_encoder.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"encoding/binary"
	"io"
	"sort"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

func writeFrameHeader(length uint64, frameType FrameType, writer *common.DataWriter) bool {
	return writer.WriteVarInt62(uint64(frameType)) && writer.WriteVarInt62(length)
}

func getTotalLength(payloadLength int, frameType FrameType) int {
	return common.GetVarInt62Len(uint64(payloadLength)) +
		common.GetVarInt62Len(uint64(frameType)) + payloadLength
}

func DataFrameHeaderLength(payloadLength uint64) int {
	return common.GetVarInt62Len(payloadLength) + common.GetVarInt62Len(uint64(Data))
}

func SerializeDataFrameHeader(payloadLength uint64) []byte {
	headerLength := DataFrameHeaderLength(payloadLength)
	header := make([]byte, headerLength)
	writer := common.NewDataWriter(header)
	if writeFrameHeader(payloadLength, Data, &writer) {
		return header
	}
	return nil
}

func SerializeHeadersFrameHeader(payloadLength uint64) []byte {
	headerLength := common.GetVarInt62Len(payloadLength) + common.GetVarInt62Len(uint64(Headers))
	frame := make([]byte, headerLength)
	writer := common.NewDataWriter(frame)
	if writeFrameHeader(payloadLength, Headers, &writer) {
		return frame
	}
	return nil
}

type settingPair struct{ id, value uint64 }

func SerializeSettingsFrame(settings SettingsFrame) []byte {
	payloadLength := 0
	orderedSettings := make([]settingPair, 0, len(settings))
	for id, value := range settings {
		orderedSettings = append(orderedSettings, settingPair{id, value})
	}
	sort.Slice(orderedSettings, func(i, j int) bool { return orderedSettings[i].id < orderedSettings[j].id })
	for _, p := range orderedSettings {
		payloadLength += common.GetVarInt62Len(p.id)
		payloadLength += common.GetVarInt62Len(p.value)
	}
	totalLength := getTotalLength(payloadLength, Settings)
	frame := make([]byte, totalLength)
	writer := common.NewDataWriter(frame)
	if !writeFrameHeader(uint64(payloadLength), Settings, &writer) {
		return nil
	}
	for _, p := range orderedSettings {
		if !writer.WriteVarInt62(p.id) || !writer.WriteVarInt62(p.value) {
			return nil
		}
	}
	return frame
}

func SerializeGoAwayFrame(goAway GoAwayFrame) []byte {
	payloadLength := common.GetVarInt62Len(goAway.ID)
	totalLength := getTotalLength(payloadLength, GoAway)
	frame := make([]byte, totalLength)
	writer := common.NewDataWriter(frame)
	if writeFrameHeader(uint64(payloadLength), GoAway, &writer) &&
		writer.WriteVarInt62(goAway.ID) {
		return frame
	}
	return nil
}

func SerializePriorityUpdateFrame(priorityUpdate PriorityUpdateFrame) []byte {
	payloadLength := common.GetVarInt62Len(priorityUpdate.PrioritizedElementID) + len(priorityUpdate.PriorityFieldValue)
	totalLength := getTotalLength(payloadLength, PriorityUpdateRequestStream)
	frame := make([]byte, totalLength)
	writer := common.NewDataWriter(frame)
	if writeFrameHeader(uint64(payloadLength), PriorityUpdateRequestStream, &writer) &&
		writer.WriteVarInt62(priorityUpdate.PrioritizedElementID) &&
		writer.WriteBytes([]byte(priorityUpdate.PriorityFieldValue)) {
		return frame
	}
	return nil
}

func SerializeAcceptCHFrame(acceptCH AcceptCHFrame) []byte {
	payloadLength := 0
	for _, entry := range acceptCH.Entries {
		payloadLength += common.GetVarInt62Len(uint64(len(entry.Origin)))
		payloadLength += len(entry.Origin)
		payloadLength += common.GetVarInt62Len(uint64(len(entry.Value)))
		payloadLength += len(entry.Value)
	}
	totalLength := getTotalLength(payloadLength, AcceptCH)
	frame := make([]byte, totalLength)
	writer := common.NewDataWriter(frame)
	if !writeFrameHeader(uint64(payloadLength), AcceptCH, &writer) {
		return nil
	}
	for _, entry := range acceptCH.Entries {
		if !writer.WriteStringPieceVarInt62([]byte(entry.Origin)) ||
			!writer.WriteStringPieceVarInt62([]byte(entry.Value)) {
			return nil
		}
	}
	return frame
}

func SerializeOriginFrame(origin OriginFrame) []byte {
	payloadLength := 0
	for _, entry := range origin.Origins {
		const lengthFieldOverhead = 2
		payloadLength += lengthFieldOverhead + len(entry)
	}
	totalLength := getTotalLength(payloadLength, Origin)
	frame := make([]byte, totalLength)
	writer := common.NewDataWriter(frame)
	if !writeFrameHeader(uint64(payloadLength), Origin, &writer) {
		return nil
	}
	for _, entry := range origin.Origins {
		if !writer.WriteStringPiece16([]byte(entry)) {
			return nil
		}
	}
	return frame
}

// QuicRandom::RandBytes writes directly into a uint32_t. The reference
// AArch64 and x86 clients interpret those four bytes as little-endian.
func randomUint32(random io.Reader) (uint32, error) {
	var b [4]byte
	if _, err := io.ReadFull(random, b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b[:]), nil
}

func SerializeGreasingFrame(random io.Reader) ([]byte, error) {
	var frameType uint64
	var payloadLength uint64
	var payload []byte
	if random == nil {
		frameType = 0x40
		payloadLength = 1
		payload = []byte("a")
	} else {
		result, err := randomUint32(random)
		if err != nil {
			return nil, err
		}
		frameType = 0x1f*uint64(result) + 0x21
		payloadLength = uint64(result % 4)
		if payloadLength > 0 {
			payload = make([]byte, payloadLength)
			if _, err = io.ReadFull(random, payload); err != nil {
				return nil, err
			}
		}
	}
	totalLength := common.GetVarInt62Len(frameType) +
		common.GetVarInt62Len(payloadLength) + int(payloadLength)
	frame := make([]byte, totalLength)
	writer := common.NewDataWriter(frame)
	success := writer.WriteVarInt62(frameType) && writer.WriteVarInt62(payloadLength)
	if payloadLength > 0 {
		success = writer.WriteBytes(payload) && success
	}
	if success {
		return frame, nil
	}
	return nil, nil
}

func SerializeWebTransportStreamFrameHeader(sessionID uint64) []byte {
	streamType := uint64(WebTransportStream)
	headerLength := common.GetVarInt62Len(streamType) + common.GetVarInt62Len(sessionID)
	frame := make([]byte, headerLength)
	writer := common.NewDataWriter(frame)
	success := writer.WriteVarInt62(streamType) && writer.WriteVarInt62(sessionID)
	if success && writer.Remaining() == 0 {
		return frame
	}
	return nil
}

func SerializeMetadataFrameHeader(payloadLength uint64) []byte {
	headerLength := common.GetVarInt62Len(payloadLength) + common.GetVarInt62Len(uint64(Metadata))
	frame := make([]byte, headerLength)
	writer := common.NewDataWriter(frame)
	if writeFrameHeader(payloadLength, Metadata, &writer) {
		return frame
	}
	return nil
}
