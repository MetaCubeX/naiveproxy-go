// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/payload_decoders/priority_update_payload_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type priorityUpdatePayloadState uint8

const (
	priorityUpdateStartDecodingFixedFields priorityUpdatePayloadState = iota
	priorityUpdateResumeDecodingFixedFields
	priorityUpdateHandleFixedFieldsStatus
	priorityUpdateReadPriorityFieldValue
)

type priorityUpdatePayloadDecoder struct {
	priorityUpdateFields PriorityUpdateFields
	payloadState         priorityUpdatePayloadState
}

func (d *priorityUpdatePayloadDecoder) startDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	state.initializeRemainders()
	d.payloadState = priorityUpdateStartDecodingFixedFields
	return d.resumeDecodingPayload(state, db)
}

func (d *priorityUpdatePayloadDecoder) resumeDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	frameHeader := state.frameHeader
	status := DecodeError
	for {
		switch d.payloadState {
		case priorityUpdateStartDecodingFixedFields:
			status = state.startDecodingStructureInPayload(&d.priorityUpdateFields, db)
			fallthrough
		case priorityUpdateHandleFixedFieldsStatus:
			if status == DecodeDone {
				state.listener.OnPriorityUpdateStart(frameHeader, d.priorityUpdateFields)
			} else {
				d.payloadState = priorityUpdateResumeDecodingFixedFields
				return status
			}
			fallthrough
		case priorityUpdateReadPriorityFieldValue:
			avail := db.Remaining()
			if avail > 0 {
				state.listener.OnPriorityUpdatePayload(db.Cursor())
				db.AdvanceCursor(avail)
				state.consumePayload(avail)
			}
			if state.remainingPayload > 0 {
				d.payloadState = priorityUpdateReadPriorityFieldValue
				return DecodeInProgress
			}
			state.listener.OnPriorityUpdateEnd()
			return DecodeDone
		case priorityUpdateResumeDecodingFixedFields:
			status = state.resumeDecodingStructureInPayload(&d.priorityUpdateFields, db)
			d.payloadState = priorityUpdateHandleFixedFieldsStatus
			continue
		}
		return DecodeError
	}
}
