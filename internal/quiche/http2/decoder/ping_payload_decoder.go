// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/payload_decoders/ping_payload_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type pingPayloadDecoder struct {
	pingFields PingFields
}

func (d *pingPayloadDecoder) startDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	frameHeader := state.frameHeader
	totalLength := int(frameHeader.PayloadLength)
	const opaqueSize = len(PingFields{})
	if db.Remaining() == opaqueSize && totalLength == opaqueSize {
		ping := PingFields(db.Cursor())
		if frameHeader.IsAck() {
			state.listener.OnPingAck(frameHeader, ping)
		} else {
			state.listener.OnPing(frameHeader, ping)
		}
		db.AdvanceCursor(opaqueSize)
		return DecodeDone
	}
	state.initializeRemainders()
	return d.handleStatus(state, state.startDecodingStructureInPayload(&d.pingFields, db))
}

func (d *pingPayloadDecoder) resumeDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	return d.handleStatus(state, state.resumeDecodingStructureInPayload(&d.pingFields, db))
}

func (d *pingPayloadDecoder) handleStatus(state *frameDecoderState, status DecodeStatus) DecodeStatus {
	if status == DecodeDone {
		if state.remainingPayload == 0 {
			frameHeader := state.frameHeader
			if frameHeader.IsAck() {
				state.listener.OnPingAck(frameHeader, d.pingFields)
			} else {
				state.listener.OnPing(frameHeader, d.pingFields)
			}
			return DecodeDone
		}
		return state.reportFrameSizeError()
	}
	return status
}
