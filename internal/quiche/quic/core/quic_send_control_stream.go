// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/quic_send_control_stream.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"io"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

// The static send streams use QuicStream for virtual frame dispatch,
// writes and the scoped packet flusher.
type staticStreamWriter interface {
	streamFrameHandler
	WriteOrBufferData([]byte, bool)
	BufferedDataBytes() uint64
	ScopedPacketFlusher() func()
}

// The stream type, SETTINGS and GREASE are distinct stream writes in
// one scoped flush, nested if the first call is a priority update.
type SendControlStream struct {
	staticStreamWriter
	settingsSent bool
	settings     SettingsFrame
	random       io.Reader
}

func newSendControlStream(writer staticStreamWriter, settings SettingsFrame, random io.Reader) *SendControlStream {
	return &SendControlStream{staticStreamWriter: writer, settings: settings.clone(), random: random}
}

func (s *SendControlStream) onStopSending(ResetStreamError) bool {
	s.onUnrecoverableError(qHTTPClosedCriticalStream, "STOP_SENDING received for send control stream")
	return false
}

func (s *SendControlStream) MaybeSendSettingsFrame() error {
	if s.settingsSent {
		return nil
	}
	flush := s.ScopedPacketFlusher()
	defer flush()
	var data [8]byte
	writer := common.NewDataWriter(data[:])
	writer.WriteVarInt62(ControlStream)
	s.WriteOrBufferData(writer.Data(), false)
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
	s.WriteOrBufferData(settingsFrame, false)
	s.settingsSent = true
	grease, err := SerializeGreasingFrame(s.random)
	if err != nil {
		return err
	}
	s.WriteOrBufferData(grease, false)
	return nil
}

func (s *SendControlStream) WritePriorityUpdate(streamID uint32, priority HttpStreamPriority) error {
	flush := s.ScopedPacketFlusher()
	defer flush()
	if err := s.MaybeSendSettingsFrame(); err != nil {
		return err
	}
	priorityFieldValue := SerializePriorityFieldValue(priority)
	priorityUpdateFrame := PriorityUpdateFrame{uint64(streamID), priorityFieldValue}
	frame := SerializePriorityUpdateFrame(priorityUpdateFrame)
	s.WriteOrBufferData(frame, false)
	return nil
}

func (s *SendControlStream) SendGoAway(id uint32) error {
	flush := s.ScopedPacketFlusher()
	defer flush()
	if err := s.MaybeSendSettingsFrame(); err != nil {
		return err
	}
	var frame GoAwayFrame
	frame.ID = uint64(id)
	s.WriteOrBufferData(SerializeGoAwayFrame(frame), false)
	return nil
}
