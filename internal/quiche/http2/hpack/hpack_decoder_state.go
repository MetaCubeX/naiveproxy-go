// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/decoder/hpack_decoder_state.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

func extractString(stringBuffer *HpackDecoderStringBuffer) string {
	if stringBuffer.IsBuffered() {
		return stringBuffer.ReleaseString()
	}
	result := string(stringBuffer.str())
	stringBuffer.Reset()
	return result
}

type HpackDecoderState struct {
	decoderTables                 HpackDecoderTables
	listener                      HpackDecoderListener
	finalHeaderTableSize          uint32
	lowestHeaderTableSize         uint32
	requireDynamicTableSizeUpdate bool
	allowDynamicTableSizeUpdate   bool
	sawDynamicTableSizeUpdate     bool
	err                           HpackDecodingError
}

func newHpackDecoderState(listener HpackDecoderListener) HpackDecoderState {
	d := HpackDecoderState{
		decoderTables:        newHpackDecoderTables(),
		listener:             listener,
		finalHeaderTableSize: decoder.DefaultHeaderTableSize,
	}
	d.lowestHeaderTableSize = d.finalHeaderTableSize
	d.allowDynamicTableSizeUpdate = true
	base.Check(d.listener != nil, "nil HPACK decoder listener")
	return d
}

func (d *HpackDecoderState) getCurrentHeaderTableSizeSetting() uint64 {
	return uint64(d.finalHeaderTableSize)
}
func (d *HpackDecoderState) getDynamicTableSize() uint64 {
	return d.decoderTables.currentHeaderTableSize()
}

func (d *HpackDecoderState) ApplyHeaderTableSizeSetting(headerTableSize uint32) {
	if headerTableSize < d.lowestHeaderTableSize {
		d.lowestHeaderTableSize = headerTableSize
	}
	d.finalHeaderTableSize = headerTableSize
}

func (d *HpackDecoderState) OnHeaderBlockStart() {
	d.allowDynamicTableSizeUpdate = true
	d.sawDynamicTableSizeUpdate = false
	d.requireDynamicTableSizeUpdate = uint64(d.lowestHeaderTableSize) < d.decoderTables.currentHeaderTableSize() ||
		uint64(d.finalHeaderTableSize) < d.decoderTables.headerTableSizeLimit()
	d.listener.OnHeaderListStart()
}

func (d *HpackDecoderState) OnIndexedHeader(index uint64) {
	if d.err != OK {
		return
	}
	if d.requireDynamicTableSizeUpdate {
		d.reportError(MissingDynamicTableSizeUpdate)
		return
	}
	d.allowDynamicTableSizeUpdate = false
	entry := d.decoderTables.Lookup(index)
	if entry != nil {
		d.listener.OnHeader(entry.Name(), entry.Value())
	} else {
		d.reportError(InvalidIndex)
	}
}

func (d *HpackDecoderState) OnNameIndexAndLiteralValue(entryType HpackEntryType, nameIndex uint64, valueBuffer *HpackDecoderStringBuffer) {
	if d.err != OK {
		return
	}
	if d.requireDynamicTableSizeUpdate {
		d.reportError(MissingDynamicTableSizeUpdate)
		return
	}
	d.allowDynamicTableSizeUpdate = false
	entry := d.decoderTables.Lookup(nameIndex)
	if entry != nil {
		value := extractString(valueBuffer)
		d.listener.OnHeader(entry.Name(), value)
		if entryType == IndexedLiteralHeader {
			d.decoderTables.insert(entry.Name(), value)
		}
	} else {
		d.reportError(InvalidNameIndex)
	}
}

func (d *HpackDecoderState) OnLiteralNameAndValue(entryType HpackEntryType, nameBuffer, valueBuffer *HpackDecoderStringBuffer) {
	if d.err != OK {
		return
	}
	if d.requireDynamicTableSizeUpdate {
		d.reportError(MissingDynamicTableSizeUpdate)
		return
	}
	d.allowDynamicTableSizeUpdate = false
	name := extractString(nameBuffer)
	value := extractString(valueBuffer)
	d.listener.OnHeader(name, value)
	if entryType == IndexedLiteralHeader {
		d.decoderTables.insert(name, value)
	}
}

func (d *HpackDecoderState) OnDynamicTableSizeUpdate(sizeLimit uint64) {
	if d.err != OK {
		return
	}
	if !d.allowDynamicTableSizeUpdate {
		d.reportError(DynamicTableSizeUpdateNotAllowed)
		return
	}
	if d.requireDynamicTableSizeUpdate {
		if sizeLimit > uint64(d.lowestHeaderTableSize) {
			d.reportError(InitialDynamicTableSizeUpdateIsAboveLowWaterMark)
			return
		}
		d.requireDynamicTableSizeUpdate = false
	} else if sizeLimit > uint64(d.finalHeaderTableSize) {
		d.reportError(DynamicTableSizeUpdateIsAboveAcknowledgedSetting)
		return
	}
	d.decoderTables.dynamicTableSizeUpdate(sizeLimit)
	if d.sawDynamicTableSizeUpdate {
		d.allowDynamicTableSizeUpdate = false
	} else {
		d.sawDynamicTableSizeUpdate = true
	}
	d.lowestHeaderTableSize = d.finalHeaderTableSize
}

func (d *HpackDecoderState) OnHpackDecodeError(err HpackDecodingError) {
	if d.err == OK {
		d.reportError(err)
	}
}

func (d *HpackDecoderState) OnHeaderBlockEnd() {
	if d.err != OK {
		return
	}
	if d.requireDynamicTableSizeUpdate {
		d.reportError(MissingDynamicTableSizeUpdate)
	} else {
		d.listener.OnHeaderListEnd()
	}
}

func (d *HpackDecoderState) reportError(err HpackDecodingError) {
	if d.err == OK {
		d.listener.OnHeaderErrorDetected(err.Error())
		d.err = err
	}
}
