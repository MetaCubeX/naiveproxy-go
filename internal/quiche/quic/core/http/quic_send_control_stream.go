// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/quic_send_control_stream.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"io"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
)

// The stream type, SETTINGS and GREASE are distinct stream writes in
// one scoped flush, nested if the first call is a priority update.
type SendControlStream struct {
	writer       StreamWriter
	settingsSent bool
	settings     SettingsFrame
	random       io.Reader
}

func NewSendControlStream(writer StreamWriter, settings SettingsFrame, random io.Reader) *SendControlStream {
	return &SendControlStream{writer: writer, settings: settings.clone(), random: random}
}

func (s *SendControlStream) MaybeSendSettingsFrame() error {
	if s.settingsSent {
		return nil
	}
	flush := s.writer.ScopedPacketFlusher()
	defer flush()
	var data [8]byte
	writer := common.NewDataWriter(data[:])
	writer.WriteVarInt62(ControlStream)
	if err := s.writer.WriteOrBufferData(writer.Data(), false); err != nil {
		return err
	}
	settings := s.settings.clone()
	// The client passes its random source. Tests use nil for the disabled
	// quic_enable_http3_grease_randomness configuration.
	if s.random == nil {
		settings[0x40] = 20
	} else {
		result, err := randomUint32(s.random)
		if err != nil {
			return err
		}
		settingID := 0x1f*uint64(result) + 0x21
		result, err = randomUint32(s.random)
		if err != nil {
			return err
		}
		settings[settingID] = uint64(result)
	}
	settingsFrame := SerializeSettingsFrame(settings)
	if err := s.writer.WriteOrBufferData(settingsFrame, false); err != nil {
		return err
	}
	s.settingsSent = true
	grease, err := SerializeGreasingFrame(s.random)
	if err != nil {
		return err
	}
	return s.writer.WriteOrBufferData(grease, false)
}

func (s *SendControlStream) WritePriorityUpdate(streamID uint32, priority core.HttpStreamPriority) error {
	flush := s.writer.ScopedPacketFlusher()
	defer flush()
	if err := s.MaybeSendSettingsFrame(); err != nil {
		return err
	}
	priorityFieldValue := core.SerializePriorityFieldValue(priority)
	priorityUpdateFrame := PriorityUpdateFrame{uint64(streamID), priorityFieldValue}
	frame := SerializePriorityUpdateFrame(priorityUpdateFrame)
	return s.writer.WriteOrBufferData(frame, false)
}

func (s *SendControlStream) SendGoAway(id uint32) error {
	flush := s.writer.ScopedPacketFlusher()
	defer flush()
	if err := s.MaybeSendSettingsFrame(); err != nil {
		return err
	}
	var frame GoAwayFrame
	frame.ID = uint64(id)
	return s.writer.WriteOrBufferData(SerializeGoAwayFrame(frame), false)
}
