// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/payload_decoders/push_promise_payload_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type pushPromisePayloadState uint8

const (
	pushPromiseReadPadLength pushPromisePayloadState = iota
	pushPromiseStartDecodingPushPromiseFields
	pushPromiseReadPayload
	pushPromiseSkipPadding
	pushPromiseResumeDecodingPushPromiseFields
)

type pushPromisePayloadDecoder struct {
	payloadState      pushPromisePayloadState
	pushPromiseFields PushPromiseFields
}

func (d *pushPromisePayloadDecoder) startDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	frameHeader := state.frameHeader
	if !frameHeader.IsPadded() {
		d.payloadState = pushPromiseStartDecodingPushPromiseFields
	} else {
		d.payloadState = pushPromiseReadPadLength
	}
	state.initializeRemainders()
	return d.resumeDecodingPayload(state, db)
}

func (d *pushPromisePayloadDecoder) resumeDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	for {
		switch d.payloadState {
		case pushPromiseReadPadLength:
			// The pad length is part of the subsequent OnPushPromiseStart.
			status := state.readPadLength(db, false)
			if status != DecodeDone {
				d.payloadState = pushPromiseReadPadLength
				return status
			}
			fallthrough
		case pushPromiseStartDecodingPushPromiseFields:
			status := state.startDecodingStructureInPayload(&d.pushPromiseFields, db)
			if status != DecodeDone {
				d.payloadState = pushPromiseResumeDecodingPushPromiseFields
				return status
			}
			d.reportPushPromise(state)
			fallthrough
		case pushPromiseReadPayload:
			// Report the fragment even when its length is zero.
			avail := state.availablePayload(db)
			state.listener.OnHpackFragment(db.Cursor()[:avail])
			db.AdvanceCursor(avail)
			state.consumePayload(avail)
			if state.remainingPayload > 0 {
				d.payloadState = pushPromiseReadPayload
				return DecodeInProgress
			}
			fallthrough
		case pushPromiseSkipPadding:
			if state.skipPadding(db) {
				state.listener.OnPushPromiseEnd()
				return DecodeDone
			}
			d.payloadState = pushPromiseSkipPadding
			return DecodeInProgress
		case pushPromiseResumeDecodingPushPromiseFields:
			status := state.resumeDecodingStructureInPayload(&d.pushPromiseFields, db)
			if status == DecodeDone {
				d.reportPushPromise(state)
				d.payloadState = pushPromiseReadPayload
				continue
			}
			d.payloadState = pushPromiseResumeDecodingPushPromiseFields
			return status
		}
		return DecodeError
	}
}

func (d *pushPromisePayloadDecoder) reportPushPromise(state *frameDecoderState) {
	frameHeader := state.frameHeader
	if frameHeader.IsPadded() {
		state.listener.OnPushPromiseStart(frameHeader, d.pushPromiseFields, 1+state.remainingPadding)
	} else {
		state.listener.OnPushPromiseStart(frameHeader, d.pushPromiseFields, 0)
	}
}
