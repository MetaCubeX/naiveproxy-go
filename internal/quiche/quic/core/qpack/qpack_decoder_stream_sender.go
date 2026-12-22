// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_decoder_stream_sender.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

type DecoderStreamSender struct {
	delegate           StreamSenderDelegate
	instructionEncoder InstructionEncoder
	buffer             []byte
}

func newDecoderStreamSender() DecoderStreamSender {
	return DecoderStreamSender{instructionEncoder: NewInstructionEncoder(HuffmanEnabled)}
}

func (s *DecoderStreamSender) SendInsertCountIncrement(increment uint64) {
	s.instructionEncoder.Encode(insertCountIncrement(increment), &s.buffer)
}

func (s *DecoderStreamSender) SendHeaderAcknowledgement(streamID uint32) {
	s.instructionEncoder.Encode(headerAcknowledgement(uint64(streamID)), &s.buffer)
}

func (s *DecoderStreamSender) SendStreamCancellation(streamID uint32) {
	s.instructionEncoder.Encode(streamCancellation(uint64(streamID)), &s.buffer)
}

func (s *DecoderStreamSender) Flush() {
	if len(s.buffer) == 0 || s.delegate == nil {
		return
	}
	bufferCopy := s.buffer
	s.buffer = nil
	s.delegate.WriteStreamData(bufferCopy)
}

func (s *DecoderStreamSender) setQpackStreamSenderDelegate(delegate StreamSenderDelegate) {
	s.delegate = delegate
}
