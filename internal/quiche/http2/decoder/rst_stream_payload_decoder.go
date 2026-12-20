// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/payload_decoders/rst_stream_payload_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type rstStreamPayloadDecoder struct {
	rstStreamFields RstStreamFields
}

func (d *rstStreamPayloadDecoder) startDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	state.initializeRemainders()
	return d.handleStatus(state, state.startDecodingStructureInPayload(&d.rstStreamFields, db))
}

func (d *rstStreamPayloadDecoder) resumeDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	return d.handleStatus(state, state.resumeDecodingStructureInPayload(&d.rstStreamFields, db))
}

func (d *rstStreamPayloadDecoder) handleStatus(state *frameDecoderState, status DecodeStatus) DecodeStatus {
	if status == DecodeDone {
		if state.remainingPayload == 0 {
			state.listener.OnRstStream(state.frameHeader, d.rstStreamFields.ErrorCode)
			return DecodeDone
		}
		return state.reportFrameSizeError()
	}
	return status
}
