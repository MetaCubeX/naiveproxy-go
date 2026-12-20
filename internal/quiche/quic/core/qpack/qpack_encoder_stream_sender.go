// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_encoder_stream_sender.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

const maxBytesBufferedByStream = 64 * 1024

type StreamSenderDelegate interface {
	WriteStreamData([]byte)
	NumBytesBuffered() uint64
}

type EncoderStreamSender struct {
	delegate           StreamSenderDelegate
	instructionEncoder InstructionEncoder
	buffer             []byte
}

func newEncoderStreamSender(huffmanEncoding HuffmanEncoding) EncoderStreamSender {
	return EncoderStreamSender{instructionEncoder: NewInstructionEncoder(huffmanEncoding)}
}

func (s *EncoderStreamSender) SendInsertWithNameReference(isStatic bool, nameIndex uint64, value string) {
	s.instructionEncoder.Encode(insertWithNameReference(isStatic, nameIndex, value), &s.buffer)
}

func (s *EncoderStreamSender) SendInsertWithoutNameReference(name, value string) {
	s.instructionEncoder.Encode(insertWithoutNameReference(name, value), &s.buffer)
}

func (s *EncoderStreamSender) SendDuplicate(index uint64) {
	s.instructionEncoder.Encode(duplicate(index), &s.buffer)
}

func (s *EncoderStreamSender) SendSetDynamicTableCapacity(capacity uint64) {
	s.instructionEncoder.Encode(setDynamicTableCapacity(capacity), &s.buffer)
}

func (s *EncoderStreamSender) BufferedByteCount() uint64 { return uint64(len(s.buffer)) }

func (s *EncoderStreamSender) CanWrite() bool {
	return s.delegate != nil && s.delegate.NumBytesBuffered()+s.BufferedByteCount() <= maxBytesBufferedByStream
}

func (s *EncoderStreamSender) Flush() {
	if len(s.buffer) == 0 {
		return
	}
	s.delegate.WriteStreamData(s.buffer)
	s.buffer = s.buffer[:0]
}

func (s *EncoderStreamSender) setQpackStreamSenderDelegate(delegate StreamSenderDelegate) {
	s.delegate = delegate
}
