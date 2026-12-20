// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_decoder_stream_receiver.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

type DecoderStreamDelegate interface {
	OnInsertCountIncrement(increment uint64)
	OnHeaderAcknowledgement(streamID uint64)
	OnStreamCancellation(streamID uint64)
	OnErrorDetected(errorCode ErrorCode, errorMessage string)
}

type DecoderStreamReceiver struct {
	instructionDecoder InstructionDecoder
	delegate           DecoderStreamDelegate
	errorDetected      bool
}

func newDecoderStreamReceiver(delegate DecoderStreamDelegate) *DecoderStreamReceiver {
	r := new(DecoderStreamReceiver)
	r.instructionDecoder = NewInstructionDecoder(decoderStreamLanguage, r)
	r.delegate = delegate
	return r
}

func (r *DecoderStreamReceiver) Decode(data []byte) {
	if len(data) == 0 || r.errorDetected {
		return
	}
	r.instructionDecoder.Decode(data)
}

func (r *DecoderStreamReceiver) OnInstructionDecoded(instruction *Instruction) bool {
	if instruction == insertCountIncrementInstruction {
		r.delegate.OnInsertCountIncrement(r.instructionDecoder.varint)
		return true
	}
	// QUICHE's QuicStreamId is 32 bits.
	if instruction == headerAcknowledgementInstruction {
		r.delegate.OnHeaderAcknowledgement(uint64(uint32(r.instructionDecoder.varint)))
		return true
	}
	r.delegate.OnStreamCancellation(uint64(uint32(r.instructionDecoder.varint)))
	return true
}

func (r *DecoderStreamReceiver) OnInstructionDecodingError(errorCode InstructionErrorCode, errorMessage string) {
	r.errorDetected = true
	quicErrorCode := InternalError
	if errorCode == IntegerTooLarge {
		quicErrorCode = DecoderStreamIntegerTooLarge
	}
	r.delegate.OnErrorDetected(quicErrorCode, errorMessage)
}
