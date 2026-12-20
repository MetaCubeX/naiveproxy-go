// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/payload_decoders/goaway_payload_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type goAwayPayloadState uint8

const (
	goAwayStartDecodingFixedFields goAwayPayloadState = iota
	goAwayHandleFixedFieldsStatus
	goAwayReadOpaqueData
	goAwayResumeDecodingFixedFields
)

type goAwayPayloadDecoder struct {
	goAwayFields GoAwayFields
	payloadState goAwayPayloadState
}

func (d *goAwayPayloadDecoder) startDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	state.initializeRemainders()
	d.payloadState = goAwayStartDecodingFixedFields
	return d.resumeDecodingPayload(state, db)
}

func (d *goAwayPayloadDecoder) resumeDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	frameHeader := state.frameHeader
	status := DecodeError
	for {
		switch d.payloadState {
		case goAwayStartDecodingFixedFields:
			status = state.startDecodingStructureInPayload(&d.goAwayFields, db)
			fallthrough
		case goAwayHandleFixedFieldsStatus:
			if status == DecodeDone {
				state.listener.OnGoAwayStart(frameHeader, d.goAwayFields)
			} else {
				d.payloadState = goAwayResumeDecodingFixedFields
				return status
			}
			fallthrough
		case goAwayReadOpaqueData:
			avail := db.Remaining()
			if avail > 0 {
				state.listener.OnGoAwayOpaqueData(db.Cursor())
				db.AdvanceCursor(avail)
				state.consumePayload(avail)
			}
			if state.remainingPayload > 0 {
				d.payloadState = goAwayReadOpaqueData
				return DecodeInProgress
			}
			state.listener.OnGoAwayEnd()
			return DecodeDone
		case goAwayResumeDecodingFixedFields:
			status = state.resumeDecodingStructureInPayload(&d.goAwayFields, db)
			d.payloadState = goAwayHandleFixedFieldsStatus
			continue
		}
		return DecodeError
	}
}
