// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/payload_decoders/continuation_payload_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type continuationPayloadDecoder struct{}

func (d continuationPayloadDecoder) startDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	frameHeader := state.frameHeader
	state.initializeRemainders()
	state.listener.OnContinuationStart(frameHeader)
	return d.resumeDecodingPayload(state, db)
}

func (continuationPayloadDecoder) resumeDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	avail := db.Remaining()
	if avail > 0 {
		state.listener.OnHpackFragment(db.Cursor())
		db.AdvanceCursor(avail)
		state.consumePayload(avail)
	}
	if state.remainingPayload == 0 {
		state.listener.OnContinuationEnd()
		return DecodeDone
	}
	return DecodeInProgress
}
