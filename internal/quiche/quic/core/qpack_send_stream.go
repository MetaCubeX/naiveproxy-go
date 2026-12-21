// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_send_stream.cc in NaiveProxy v154.0.8037.49-5.

package core

import "github.com/metacubex/naiveproxy-go/internal/quiche/common"

// qpackSendStream writes the stream type only with the first instruction.
type qpackSendStream struct {
	staticStreamWriter
	http3StreamType uint64
	streamTypeSent  bool
}

func newQpackSendStream(writer staticStreamWriter, streamType uint64) *qpackSendStream {
	return &qpackSendStream{staticStreamWriter: writer, http3StreamType: streamType}
}

func (s *qpackSendStream) onStopSending(ResetStreamError) bool {
	s.onUnrecoverableError(qHTTPClosedCriticalStream, "STOP_SENDING received for QPACK send stream")
	return false
}

func (s *qpackSendStream) WriteStreamData(data []byte) {
	flush := s.ScopedPacketFlusher()
	defer flush()
	s.maybeSendStreamType()
	s.WriteOrBufferData(data, false)
}

func (s *qpackSendStream) NumBytesBuffered() uint64 { return s.BufferedDataBytes() }

func (s *qpackSendStream) maybeSendStreamType() {
	if !s.streamTypeSent {
		var streamType [8]byte
		writer := common.NewDataWriter(streamType[:])
		writer.WriteVarInt62(s.http3StreamType)
		s.WriteOrBufferData(writer.Data(), false)
		s.streamTypeSent = true
	}
}
