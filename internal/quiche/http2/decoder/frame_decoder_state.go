// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/frame_decoder_state.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package decoder incrementally decodes HTTP/2 frame headers and payloads.
package decoder

type frameDecoderState struct {
	listener                           FrameDecoderListener
	frameHeader                        FrameHeader
	remainingPayload, remainingPadding int
	structureDecoder                   structureDecoder
}

func (s *frameDecoderState) startDecodingStructureInPayload(out structure, db *DecodeBuffer) DecodeStatus {
	status := s.structureDecoder.start(out, db, &s.remainingPayload)
	if status != DecodeError {
		return status
	}
	return s.reportFrameSizeError()
}

func (s *frameDecoderState) resumeDecodingStructureInPayload(out structure, db *DecodeBuffer) DecodeStatus {
	if s.structureDecoder.resume(out, db, &s.remainingPayload) {
		return DecodeDone
	}
	if s.remainingPayload > 0 {
		return DecodeInProgress
	}
	return s.reportFrameSizeError()
}

func (s *frameDecoderState) initializeRemainders() {
	s.remainingPayload = int(s.frameHeader.PayloadLength)
	s.remainingPadding = 0
}

func (s *frameDecoderState) remainingTotalPayload() int {
	return s.remainingPayload + s.remainingPadding
}

func (s *frameDecoderState) availablePayload(db *DecodeBuffer) int {
	return db.MinLengthRemaining(s.remainingPayload)
}

func (s *frameDecoderState) availablePadding(db *DecodeBuffer) int {
	return db.MinLengthRemaining(s.remainingPadding)
}

func (s *frameDecoderState) consumePayload(amount int) {
	s.remainingPayload -= amount
}

func (s *frameDecoderState) startDecodingFrameHeader(db *DecodeBuffer) bool {
	return s.structureDecoder.startHeader(&s.frameHeader, db)
}

func (s *frameDecoderState) resumeDecodingFrameHeader(db *DecodeBuffer) bool {
	return s.structureDecoder.resumeHeader(&s.frameHeader, db)
}

func (s *frameDecoderState) retainFlags(validFlags byte) {
	s.frameHeader.retainFlags(validFlags)
}

func (s *frameDecoderState) clearFlags() {
	s.frameHeader.Flags = 0
}

func (s *frameDecoderState) readPadLength(db *DecodeBuffer, reportPadLength bool) DecodeStatus {
	totalPayload := int(s.frameHeader.PayloadLength)
	if db.HasData() {
		padLength := int(db.DecodeUInt8())
		totalPadding := padLength + 1
		if totalPadding <= totalPayload {
			s.remainingPadding = padLength
			s.remainingPayload = totalPayload - totalPadding
			if reportPadLength {
				s.listener.OnPadLength(padLength)
			}
			return DecodeDone
		}
		missingLength := totalPadding - totalPayload
		s.remainingPayload = totalPayload - 1
		s.remainingPadding = 0
		s.listener.OnPaddingTooLong(s.frameHeader, missingLength)
		return DecodeError
	}
	if totalPayload == 0 {
		s.remainingPayload = 0
		s.remainingPadding = 0
		s.listener.OnPaddingTooLong(s.frameHeader, 1)
		return DecodeError
	}
	return DecodeInProgress
}

func (s *frameDecoderState) skipPadding(db *DecodeBuffer) bool {
	avail := s.availablePadding(db)
	if avail > 0 {
		s.listener.OnPadding(db.Cursor()[:avail])
		db.AdvanceCursor(avail)
		s.remainingPadding -= avail
	}
	return s.remainingPadding == 0
}

func (s *frameDecoderState) reportFrameSizeError() DecodeStatus {
	s.listener.OnFrameSizeError(s.frameHeader)
	return DecodeError
}
