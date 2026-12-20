// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_send_stream.cc in NaiveProxy v154.0.8037.49-5.

package qpack

import "github.com/metacubex/naiveproxy-go/internal/quiche/common"

type StreamWriter interface {
	WriteOrBufferData(data []byte, fin bool) error
	BufferedDataBytes() uint64
	ScopedPacketFlusher() func()
}

// SendStream writes the stream type only with the first instruction.
type SendStream struct {
	writer          StreamWriter
	http3StreamType uint64
	streamTypeSent  bool
	Err             error
}

func NewSendStream(writer StreamWriter, streamType uint64) *SendStream {
	return &SendStream{writer: writer, http3StreamType: streamType}
}

func (s *SendStream) WriteStreamData(data []byte) {
	flush := s.writer.ScopedPacketFlusher()
	defer flush()
	s.maybeSendStreamType()
	s.writeOrBufferData(data, false)
}

func (s *SendStream) NumBytesBuffered() uint64 { return s.writer.BufferedDataBytes() }

func (s *SendStream) maybeSendStreamType() {
	if !s.streamTypeSent {
		var streamType [8]byte
		writer := common.NewDataWriter(streamType[:])
		writer.WriteVarInt62(s.http3StreamType)
		s.writeOrBufferData(writer.Data(), false)
		s.streamTypeSent = true
	}
}

// core.Stream returns errors directly. Retain the first one for the owner
// of the packet flush, suppressing further writes on the closed stream.
func (s *SendStream) writeOrBufferData(data []byte, fin bool) {
	if s.Err == nil {
		s.Err = s.writer.WriteOrBufferData(data, fin)
	}
}
