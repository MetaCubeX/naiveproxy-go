// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/http2_frame_decoder.cc in NaiveProxy v154.0.8037.49-5.

package decoder

type decoderState uint8

const (
	startDecodingHeader decoderState = iota
	resumeDecodingHeader
	resumeDecodingPayload
	discardPayload
)

type FrameDecoder struct {
	frameDecoderState frameDecoderState

	// QUICHE stores these in a union. A connection only has one frame
	// decoder, so keep its typed payload states inline without unsafe.
	altSvcPayloadDecoder         altSvcPayloadDecoder
	continuationPayloadDecoder   continuationPayloadDecoder
	dataPayloadDecoder           dataPayloadDecoder
	goAwayPayloadDecoder         goAwayPayloadDecoder
	headersPayloadDecoder        headersPayloadDecoder
	pingPayloadDecoder           pingPayloadDecoder
	priorityPayloadDecoder       priorityPayloadDecoder
	priorityUpdatePayloadDecoder priorityUpdatePayloadDecoder
	pushPromisePayloadDecoder    pushPromisePayloadDecoder
	rstStreamPayloadDecoder      rstStreamPayloadDecoder
	settingsPayloadDecoder       settingsPayloadDecoder
	unknownPayloadDecoder        unknownPayloadDecoder
	windowUpdatePayloadDecoder   windowUpdatePayloadDecoder

	state              decoderState
	maximumPayloadSize int
}

func NewFrameDecoder(listener FrameDecoderListener) *FrameDecoder {
	f := &FrameDecoder{state: startDecodingHeader, maximumPayloadSize: DefaultMaxFrameSize}
	f.SetListener(listener)
	return f
}

func (f *FrameDecoder) SetListener(listener FrameDecoderListener) {
	if listener == nil {
		listener = NoOpListener{}
	}
	f.frameDecoderState.listener = listener
}

func (f *FrameDecoder) listener() FrameDecoderListener { return f.frameDecoderState.listener }

func (f *FrameDecoder) SetMaximumPayloadSize(n int) { f.maximumPayloadSize = n }
func (f *FrameDecoder) IsDiscardingPayload() bool   { return f.state == discardPayload }

func (f *FrameDecoder) DecodeFrame(db *DecodeBuffer) DecodeStatus {
	switch f.state {
	case startDecodingHeader:
		if f.frameDecoderState.startDecodingFrameHeader(db) {
			return f.startDecodingPayload(db)
		}
		f.state = resumeDecodingHeader
		return DecodeInProgress

	case resumeDecodingHeader:
		if f.frameDecoderState.resumeDecodingFrameHeader(db) {
			return f.startDecodingPayload(db)
		}
		return DecodeInProgress

	case resumeDecodingPayload:
		return f.resumeDecodingPayload(db)

	case discardPayload:
		return f.discardPayload(db)
	}
	return DecodeError
}

func (f *FrameDecoder) RemainingPayload() int { return f.frameDecoderState.remainingPayload }
func (f *FrameDecoder) RemainingPadding() int { return f.frameDecoderState.remainingPadding }

func (f *FrameDecoder) startDecodingPayload(db *DecodeBuffer) DecodeStatus {
	state := &f.frameDecoderState
	header := state.frameHeader
	if !f.listener().OnFrameHeader(header) {
		f.state = discardPayload
		state.initializeRemainders()
		return DecodeError
	}
	if int(header.PayloadLength) > f.maximumPayloadSize {
		f.state = discardPayload
		state.initializeRemainders()
		f.listener().OnFrameSizeError(header)
		return DecodeError
	}

	// The listener sees the original flags. Each StartDecoding...Payload
	// applies its frame-specific mask only after that callback.
	subset := db.Subset(int(header.PayloadLength))
	defer subset.Commit()
	var status DecodeStatus
	switch header.Type {
	case Data:
		status = f.startDecodingDataPayload(&subset.DecodeBuffer)
	case Headers:
		status = f.startDecodingHeadersPayload(&subset.DecodeBuffer)
	case Priority:
		status = f.startDecodingPriorityPayload(&subset.DecodeBuffer)
	case RstStream:
		status = f.startDecodingRstStreamPayload(&subset.DecodeBuffer)
	case Settings:
		status = f.startDecodingSettingsPayload(&subset.DecodeBuffer)
	case PushPromise:
		status = f.startDecodingPushPromisePayload(&subset.DecodeBuffer)
	case Ping:
		status = f.startDecodingPingPayload(&subset.DecodeBuffer)
	case GoAway:
		status = f.startDecodingGoAwayPayload(&subset.DecodeBuffer)
	case WindowUpdate:
		status = f.startDecodingWindowUpdatePayload(&subset.DecodeBuffer)
	case Continuation:
		status = f.startDecodingContinuationPayload(&subset.DecodeBuffer)
	case AltSvc:
		status = f.startDecodingAltSvcPayload(&subset.DecodeBuffer)
	case PriorityUpdate:
		status = f.startDecodingPriorityUpdatePayload(&subset.DecodeBuffer)
	default:
		status = f.startDecodingUnknownPayload(&subset.DecodeBuffer)
	}
	if status == DecodeDone {
		f.state = startDecodingHeader
		return status
	} else if status == DecodeInProgress {
		f.state = resumeDecodingPayload
		return status
	} else {
		f.state = discardPayload
		return status
	}
}

func (f *FrameDecoder) resumeDecodingPayload(db *DecodeBuffer) DecodeStatus {
	state := &f.frameDecoderState
	remaining := state.remainingTotalPayload()
	subset := db.Subset(remaining)
	defer subset.Commit()
	var status DecodeStatus
	switch state.frameHeader.Type {
	case Data:
		status = f.resumeDecodingDataPayload(&subset.DecodeBuffer)
	case Headers:
		status = f.resumeDecodingHeadersPayload(&subset.DecodeBuffer)
	case Priority:
		status = f.resumeDecodingPriorityPayload(&subset.DecodeBuffer)
	case RstStream:
		status = f.resumeDecodingRstStreamPayload(&subset.DecodeBuffer)
	case Settings:
		status = f.resumeDecodingSettingsPayload(&subset.DecodeBuffer)
	case PushPromise:
		status = f.resumeDecodingPushPromisePayload(&subset.DecodeBuffer)
	case Ping:
		status = f.resumeDecodingPingPayload(&subset.DecodeBuffer)
	case GoAway:
		status = f.resumeDecodingGoAwayPayload(&subset.DecodeBuffer)
	case WindowUpdate:
		status = f.resumeDecodingWindowUpdatePayload(&subset.DecodeBuffer)
	case Continuation:
		status = f.resumeDecodingContinuationPayload(&subset.DecodeBuffer)
	case AltSvc:
		status = f.resumeDecodingAltSvcPayload(&subset.DecodeBuffer)
	case PriorityUpdate:
		status = f.resumeDecodingPriorityUpdatePayload(&subset.DecodeBuffer)
	default:
		status = f.resumeDecodingUnknownPayload(&subset.DecodeBuffer)
	}
	if status == DecodeDone {
		f.state = startDecodingHeader
		return status
	} else if status == DecodeInProgress {
		return status
	} else {
		f.state = discardPayload
		return status
	}
}

func (f *FrameDecoder) retainFlags(validFlags byte) {
	f.frameDecoderState.retainFlags(validFlags)
}

func (f *FrameDecoder) clearFlags() { f.frameDecoderState.clearFlags() }

func (f *FrameDecoder) startDecodingAltSvcPayload(db *DecodeBuffer) DecodeStatus {
	f.clearFlags()
	return f.altSvcPayloadDecoder.startDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) resumeDecodingAltSvcPayload(db *DecodeBuffer) DecodeStatus {
	return f.altSvcPayloadDecoder.resumeDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) startDecodingContinuationPayload(db *DecodeBuffer) DecodeStatus {
	f.retainFlags(FlagEndHeaders)
	return f.continuationPayloadDecoder.startDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) resumeDecodingContinuationPayload(db *DecodeBuffer) DecodeStatus {
	return f.continuationPayloadDecoder.resumeDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) startDecodingDataPayload(db *DecodeBuffer) DecodeStatus {
	f.retainFlags(FlagEndStream | FlagPadded)
	return f.dataPayloadDecoder.startDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) resumeDecodingDataPayload(db *DecodeBuffer) DecodeStatus {
	return f.dataPayloadDecoder.resumeDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) startDecodingGoAwayPayload(db *DecodeBuffer) DecodeStatus {
	f.clearFlags()
	return f.goAwayPayloadDecoder.startDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) resumeDecodingGoAwayPayload(db *DecodeBuffer) DecodeStatus {
	return f.goAwayPayloadDecoder.resumeDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) startDecodingHeadersPayload(db *DecodeBuffer) DecodeStatus {
	f.retainFlags(FlagEndStream | FlagEndHeaders | FlagPadded | FlagPriority)
	return f.headersPayloadDecoder.startDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) resumeDecodingHeadersPayload(db *DecodeBuffer) DecodeStatus {
	return f.headersPayloadDecoder.resumeDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) startDecodingPingPayload(db *DecodeBuffer) DecodeStatus {
	f.retainFlags(FlagAck)
	return f.pingPayloadDecoder.startDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) resumeDecodingPingPayload(db *DecodeBuffer) DecodeStatus {
	return f.pingPayloadDecoder.resumeDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) startDecodingPriorityPayload(db *DecodeBuffer) DecodeStatus {
	f.clearFlags()
	return f.priorityPayloadDecoder.startDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) resumeDecodingPriorityPayload(db *DecodeBuffer) DecodeStatus {
	return f.priorityPayloadDecoder.resumeDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) startDecodingPriorityUpdatePayload(db *DecodeBuffer) DecodeStatus {
	f.clearFlags()
	return f.priorityUpdatePayloadDecoder.startDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) resumeDecodingPriorityUpdatePayload(db *DecodeBuffer) DecodeStatus {
	return f.priorityUpdatePayloadDecoder.resumeDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) startDecodingPushPromisePayload(db *DecodeBuffer) DecodeStatus {
	f.retainFlags(FlagEndHeaders | FlagPadded)
	return f.pushPromisePayloadDecoder.startDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) resumeDecodingPushPromisePayload(db *DecodeBuffer) DecodeStatus {
	return f.pushPromisePayloadDecoder.resumeDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) startDecodingRstStreamPayload(db *DecodeBuffer) DecodeStatus {
	f.clearFlags()
	return f.rstStreamPayloadDecoder.startDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) resumeDecodingRstStreamPayload(db *DecodeBuffer) DecodeStatus {
	return f.rstStreamPayloadDecoder.resumeDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) startDecodingSettingsPayload(db *DecodeBuffer) DecodeStatus {
	f.retainFlags(FlagAck)
	return f.settingsPayloadDecoder.startDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) resumeDecodingSettingsPayload(db *DecodeBuffer) DecodeStatus {
	return f.settingsPayloadDecoder.resumeDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) startDecodingUnknownPayload(db *DecodeBuffer) DecodeStatus {
	return f.unknownPayloadDecoder.startDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) resumeDecodingUnknownPayload(db *DecodeBuffer) DecodeStatus {
	return f.unknownPayloadDecoder.resumeDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) startDecodingWindowUpdatePayload(db *DecodeBuffer) DecodeStatus {
	f.clearFlags()
	return f.windowUpdatePayloadDecoder.startDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) resumeDecodingWindowUpdatePayload(db *DecodeBuffer) DecodeStatus {
	return f.windowUpdatePayloadDecoder.resumeDecodingPayload(&f.frameDecoderState, db)
}

func (f *FrameDecoder) discardPayload(db *DecodeBuffer) DecodeStatus {
	state := &f.frameDecoderState
	state.remainingPayload += state.remainingPadding
	state.remainingPadding = 0
	avail := state.availablePayload(db)
	if avail > 0 {
		state.consumePayload(avail)
		db.AdvanceCursor(avail)
	}
	if state.remainingPayload == 0 {
		f.state = startDecodingHeader
		return DecodeDone
	}
	return DecodeInProgress
}
