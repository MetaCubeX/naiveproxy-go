// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/payload_decoders/window_update_payload_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type windowUpdatePayloadDecoder struct {
	windowUpdateFields WindowUpdateFields
}

func (d *windowUpdatePayloadDecoder) startDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	frameHeader := state.frameHeader
	totalLength := int(frameHeader.PayloadLength)
	if db.Remaining() == d.windowUpdateFields.encodedSize() && totalLength == d.windowUpdateFields.encodedSize() {
		d.windowUpdateFields.doDecode(db)
		state.listener.OnWindowUpdate(frameHeader, d.windowUpdateFields.WindowSizeIncrement)
		return DecodeDone
	}
	state.initializeRemainders()
	return d.handleStatus(state, state.startDecodingStructureInPayload(&d.windowUpdateFields, db))
}

func (d *windowUpdatePayloadDecoder) resumeDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	return d.handleStatus(state, state.resumeDecodingStructureInPayload(&d.windowUpdateFields, db))
}

func (d *windowUpdatePayloadDecoder) handleStatus(state *frameDecoderState, status DecodeStatus) DecodeStatus {
	if status == DecodeDone {
		if state.remainingPayload == 0 {
			state.listener.OnWindowUpdate(state.frameHeader, d.windowUpdateFields.WindowSizeIncrement)
			return DecodeDone
		}
		return state.reportFrameSizeError()
	}
	return status
}
