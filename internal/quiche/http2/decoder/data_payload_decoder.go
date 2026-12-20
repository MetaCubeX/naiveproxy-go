// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/payload_decoders/data_payload_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type dataPayloadState uint8

const (
	dataReadPadLength dataPayloadState = iota
	dataReadPayload
	dataSkipPadding
)

type dataPayloadDecoder struct {
	payloadState dataPayloadState
}

func (d *dataPayloadDecoder) startDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	frameHeader := state.frameHeader
	totalLength := int(frameHeader.PayloadLength)
	if !frameHeader.IsPadded() {
		if db.Remaining() == totalLength {
			state.listener.OnDataStart(frameHeader)
			if totalLength > 0 {
				state.listener.OnDataPayload(db.Cursor())
				db.AdvanceCursor(totalLength)
			}
			state.listener.OnDataEnd()
			return DecodeDone
		}
		d.payloadState = dataReadPayload
	} else {
		d.payloadState = dataReadPadLength
	}
	state.initializeRemainders()
	state.listener.OnDataStart(frameHeader)
	return d.resumeDecodingPayload(state, db)
}

func (d *dataPayloadDecoder) resumeDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	switch d.payloadState {
	case dataReadPadLength:
		status := state.readPadLength(db, true)
		if status != DecodeDone {
			return status
		}
		fallthrough
	case dataReadPayload:
		avail := state.availablePayload(db)
		if avail > 0 {
			state.listener.OnDataPayload(db.Cursor()[:avail])
			db.AdvanceCursor(avail)
			state.consumePayload(avail)
		}
		if state.remainingPayload > 0 {
			d.payloadState = dataReadPayload
			return DecodeInProgress
		}
		fallthrough
	case dataSkipPadding:
		if state.skipPadding(db) {
			state.listener.OnDataEnd()
			return DecodeDone
		}
		d.payloadState = dataSkipPadding
		return DecodeInProgress
	}
	return DecodeError
}
