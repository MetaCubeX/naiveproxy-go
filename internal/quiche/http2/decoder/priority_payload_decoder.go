// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/payload_decoders/priority_payload_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type priorityPayloadDecoder struct {
	priorityFields PriorityFields
}

func (d *priorityPayloadDecoder) startDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	state.initializeRemainders()
	return d.handleStatus(state, state.startDecodingStructureInPayload(&d.priorityFields, db))
}

func (d *priorityPayloadDecoder) resumeDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	return d.handleStatus(state, state.resumeDecodingStructureInPayload(&d.priorityFields, db))
}

func (d *priorityPayloadDecoder) handleStatus(state *frameDecoderState, status DecodeStatus) DecodeStatus {
	if status == DecodeDone {
		if state.remainingPayload == 0 {
			state.listener.OnPriorityFrame(state.frameHeader, d.priorityFields)
			return DecodeDone
		}
		return state.reportFrameSizeError()
	}
	return status
}
