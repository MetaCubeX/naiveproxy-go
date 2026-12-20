// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/payload_decoders/altsvc_payload_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type altSvcPayloadState uint8

const (
	altSvcStartDecodingStruct altSvcPayloadState = iota
	altSvcMaybeDecodedStruct
	altSvcDecodingStrings
	altSvcResumeDecodingStruct
)

type altSvcPayloadDecoder struct {
	altSvcFields AltSvcFields
	payloadState altSvcPayloadState
}

func (d *altSvcPayloadDecoder) startDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	state.initializeRemainders()
	d.payloadState = altSvcStartDecodingStruct
	return d.resumeDecodingPayload(state, db)
}

func (d *altSvcPayloadDecoder) resumeDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	frameHeader := state.frameHeader
	status := DecodeError
	for {
		switch d.payloadState {
		case altSvcStartDecodingStruct:
			status = state.startDecodingStructureInPayload(&d.altSvcFields, db)
			fallthrough
		case altSvcMaybeDecodedStruct:
			if status == DecodeDone && int(d.altSvcFields.OriginLength) <= state.remainingPayload {
				originLength := int(d.altSvcFields.OriginLength)
				valueLength := state.remainingPayload - originLength
				state.listener.OnAltSvcStart(frameHeader, originLength, valueLength)
			} else if status != DecodeDone {
				d.payloadState = altSvcResumeDecodingStruct
				return status
			} else {
				return state.reportFrameSizeError()
			}
			fallthrough
		case altSvcDecodingStrings:
			return d.decodeStrings(state, db)
		case altSvcResumeDecodingStruct:
			status = state.resumeDecodingStructureInPayload(&d.altSvcFields, db)
			d.payloadState = altSvcMaybeDecodedStruct
			continue
		}
		return DecodeError
	}
}

func (d *altSvcPayloadDecoder) decodeStrings(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	originLength := int(d.altSvcFields.OriginLength)
	valueLength := int(state.frameHeader.PayloadLength) - originLength - d.altSvcFields.encodedSize()
	if state.remainingPayload > valueLength {
		remainingOriginLength := state.remainingPayload - valueLength
		avail := db.MinLengthRemaining(remainingOriginLength)
		state.listener.OnAltSvcOriginData(db.Cursor()[:avail])
		db.AdvanceCursor(avail)
		state.consumePayload(avail)
		if remainingOriginLength > avail {
			d.payloadState = altSvcDecodingStrings
			return DecodeInProgress
		}
	}
	if db.HasData() {
		avail := db.Remaining()
		state.listener.OnAltSvcValueData(db.Cursor())
		db.AdvanceCursor(avail)
		state.consumePayload(avail)
	}
	if state.remainingPayload == 0 {
		state.listener.OnAltSvcEnd()
		return DecodeDone
	}
	d.payloadState = altSvcDecodingStrings
	return DecodeInProgress
}
