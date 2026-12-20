// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_encoder_stream_receiver.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

type EncoderStreamDelegate interface {
	OnInsertWithNameReference(isStatic bool, index uint64, value string)
	OnInsertWithoutNameReference(name, value string)
	OnDuplicate(index uint64)
	OnSetDynamicTableCapacity(capacity uint64)
	OnErrorDetected(errorCode ErrorCode, errorMessage string)
}

type EncoderStreamReceiver struct {
	instructionDecoder InstructionDecoder
	delegate           EncoderStreamDelegate
	errorDetected      bool
}

func newEncoderStreamReceiver(delegate EncoderStreamDelegate) *EncoderStreamReceiver {
	r := new(EncoderStreamReceiver)
	r.instructionDecoder = NewInstructionDecoder(encoderStreamLanguage, r)
	r.delegate = delegate
	return r
}

func (r *EncoderStreamReceiver) Decode(data []byte) {
	if len(data) == 0 || r.errorDetected {
		return
	}
	r.instructionDecoder.Decode(data)
}

func (r *EncoderStreamReceiver) OnInstructionDecoded(instruction *Instruction) bool {
	if instruction == insertWithNameReferenceInstruction {
		r.delegate.OnInsertWithNameReference(r.instructionDecoder.sBit,
			r.instructionDecoder.varint, string(r.instructionDecoder.value))
		return true
	}
	if instruction == insertWithoutNameReferenceInstruction {
		r.delegate.OnInsertWithoutNameReference(
			string(r.instructionDecoder.name), string(r.instructionDecoder.value))
		return true
	}
	if instruction == duplicateInstruction {
		r.delegate.OnDuplicate(r.instructionDecoder.varint)
		return true
	}
	r.delegate.OnSetDynamicTableCapacity(r.instructionDecoder.varint)
	return true
}

func (r *EncoderStreamReceiver) OnInstructionDecodingError(errorCode InstructionErrorCode, errorMessage string) {
	r.errorDetected = true
	var quicErrorCode ErrorCode
	switch errorCode {
	case IntegerTooLarge:
		quicErrorCode = EncoderStreamIntegerTooLarge
	case StringLiteralTooLong:
		quicErrorCode = EncoderStreamStringLiteralTooLong
	case HuffmanEncodingError:
		quicErrorCode = EncoderStreamHuffmanEncodingError
	default:
		quicErrorCode = InternalError
	}
	r.delegate.OnErrorDetected(quicErrorCode, errorMessage)
}
