// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/decoder/hpack_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package hpack encodes and decodes HPACK header blocks for HTTP/2.
package hpack

type HpackDecoder struct {
	decoderState HpackDecoderState
	entryBuffer  HpackWholeEntryBuffer
	blockDecoder HpackBlockDecoder[*HpackWholeEntryBuffer]
	err          HpackDecodingError
}

func NewHpackDecoder(listener HpackDecoderListener, maxStringSize uint64) *HpackDecoder {
	d := new(HpackDecoder)
	d.decoderState = newHpackDecoderState(listener)
	d.entryBuffer = newHpackWholeEntryBuffer(&d.decoderState, maxStringSize)
	d.blockDecoder = newHpackBlockDecoder(&d.entryBuffer)
	return d
}

func (d *HpackDecoder) SetMaxStringSizeBytes(size uint64) { d.entryBuffer.setMaxStringSizeBytes(size) }

func (d *HpackDecoder) ApplyHeaderTableSizeSetting(size uint32) {
	d.decoderState.ApplyHeaderTableSizeSetting(size)
}

func (d *HpackDecoder) GetCurrentHeaderTableSizeSetting() uint64 {
	return d.decoderState.getCurrentHeaderTableSizeSetting()
}

func (d *HpackDecoder) GetDynamicTableSize() uint64 {
	return d.decoderState.getDynamicTableSize()
}

func (d *HpackDecoder) ErrorCode() HpackDecodingError { return d.err }

func (d *HpackDecoder) StartDecodingBlock() bool {
	if d.DetectError() {
		return false
	}
	d.blockDecoder.Reset()
	d.decoderState.OnHeaderBlockStart()
	return true
}

func (d *HpackDecoder) DecodeFragment(db *DecodeBuffer) bool {
	if d.DetectError() {
		return false
	}
	status := d.blockDecoder.Decode(db)
	if status == DecodeError {
		d.reportError(d.blockDecoder.errorCode())
		return false
	} else if d.DetectError() {
		return false
	}
	if !d.blockDecoder.beforeEntry {
		d.entryBuffer.BufferStringsIfUnbuffered()
	}
	return true
}

func (d *HpackDecoder) EndDecodingBlock() bool {
	if d.DetectError() {
		return false
	}
	if !d.blockDecoder.beforeEntry {
		d.reportError(TruncatedBlock)
		return false
	}
	d.decoderState.OnHeaderBlockEnd()
	if d.DetectError() {
		return false
	}
	return true
}

func (d *HpackDecoder) DetectError() bool {
	if d.err != OK {
		return true
	}
	if d.decoderState.err != OK {
		d.err = d.decoderState.err
	}
	return d.err != OK
}

func (d *HpackDecoder) reportError(err HpackDecodingError) {
	if d.err == OK {
		d.err = err
		d.decoderState.listener.OnHeaderErrorDetected(err.Error())
	}
}
