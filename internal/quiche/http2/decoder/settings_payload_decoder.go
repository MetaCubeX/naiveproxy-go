// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/payload_decoders/settings_payload_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type settingsPayloadDecoder struct {
	settingFields SettingFields
}

func (d *settingsPayloadDecoder) startDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	frameHeader := state.frameHeader
	totalLength := int(frameHeader.PayloadLength)
	if frameHeader.IsAck() {
		if totalLength == 0 {
			state.listener.OnSettingsAck(frameHeader)
			return DecodeDone
		}
		state.initializeRemainders()
		return state.reportFrameSizeError()
	}
	state.initializeRemainders()
	state.listener.OnSettingsStart(frameHeader)
	return d.startDecodingSettings(state, db)
}

func (d *settingsPayloadDecoder) resumeDecodingPayload(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	status := state.resumeDecodingStructureInPayload(&d.settingFields, db)
	if status == DecodeDone {
		state.listener.OnSetting(d.settingFields)
		return d.startDecodingSettings(state, db)
	}
	return status
}

func (d *settingsPayloadDecoder) startDecodingSettings(state *frameDecoderState, db *DecodeBuffer) DecodeStatus {
	for state.remainingPayload > 0 {
		status := state.startDecodingStructureInPayload(&d.settingFields, db)
		if status == DecodeDone {
			state.listener.OnSetting(d.settingFields)
			continue
		}
		return status
	}
	state.listener.OnSettingsEnd()
	return DecodeDone
}
