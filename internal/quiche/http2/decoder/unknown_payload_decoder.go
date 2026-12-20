// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/payload_decoders/unknown_payload_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type unknownPayloadDecoder struct{}

func (d unknownPayloadDecoder) startDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	frameHeader := state.frameHeader
	state.initializeRemainders()
	state.listener.OnUnknownStart(frameHeader)
	return d.resumeDecodingPayload(state, db)
}

func (unknownPayloadDecoder) resumeDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	avail := db.Remaining()
	if avail > 0 {
		state.listener.OnUnknownPayload(db.Cursor())
		db.AdvanceCursor(avail)
		state.consumePayload(avail)
	}
	if state.remainingPayload == 0 {
		state.listener.OnUnknownEnd()
		return DecodeDone
	}
	return DecodeInProgress
}
