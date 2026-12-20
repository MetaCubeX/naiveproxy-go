// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/payload_decoders/headers_payload_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type headersPayloadState uint8

const (
	headersReadPadLength headersPayloadState = iota
	headersStartDecodingPriorityFields
	headersReadPayload
	headersSkipPadding
	headersResumeDecodingPriorityFields
)

type headersPayloadDecoder struct {
	payloadState   headersPayloadState
	priorityFields PriorityFields
}

func (d *headersPayloadDecoder) startDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	frameHeader := state.frameHeader
	totalLength := int(frameHeader.PayloadLength)
	const payloadFlags = FlagPadded | FlagPriority
	if !frameHeader.HasAnyFlags(payloadFlags) {
		if db.Remaining() == totalLength {
			state.listener.OnHeadersStart(frameHeader)
			if totalLength > 0 {
				state.listener.OnHpackFragment(db.Cursor())
				db.AdvanceCursor(totalLength)
			}
			state.listener.OnHeadersEnd()
			return DecodeDone
		}
		d.payloadState = headersReadPayload
	} else if frameHeader.IsPadded() {
		d.payloadState = headersReadPadLength
	} else {
		d.payloadState = headersStartDecodingPriorityFields
	}
	state.initializeRemainders()
	state.listener.OnHeadersStart(frameHeader)
	return d.resumeDecodingPayload(state, db)
}

func (d *headersPayloadDecoder) resumeDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	frameHeader := state.frameHeader
	for {
		switch d.payloadState {
		case headersReadPadLength:
			status := state.readPadLength(db, true)
			if status != DecodeDone {
				return status
			}
			if !frameHeader.HasPriority() {
				d.payloadState = headersReadPayload
				continue
			}
			fallthrough
		case headersStartDecodingPriorityFields:
			status := state.startDecodingStructureInPayload(&d.priorityFields, db)
			if status != DecodeDone {
				d.payloadState = headersResumeDecodingPriorityFields
				return status
			}
			state.listener.OnHeadersPriority(d.priorityFields)
			fallthrough
		case headersReadPayload:
			avail := state.availablePayload(db)
			if avail > 0 {
				state.listener.OnHpackFragment(db.Cursor()[:avail])
				db.AdvanceCursor(avail)
				state.consumePayload(avail)
			}
			if state.remainingPayload > 0 {
				d.payloadState = headersReadPayload
				return DecodeInProgress
			}
			fallthrough
		case headersSkipPadding:
			if state.skipPadding(db) {
				state.listener.OnHeadersEnd()
				return DecodeDone
			}
			d.payloadState = headersSkipPadding
			return DecodeInProgress
		case headersResumeDecodingPriorityFields:
			status := state.resumeDecodingStructureInPayload(&d.priorityFields, db)
			if status != DecodeDone {
				return status
			}
			state.listener.OnHeadersPriority(d.priorityFields)
			d.payloadState = headersReadPayload
			continue
		}
		return DecodeError
	}
}
