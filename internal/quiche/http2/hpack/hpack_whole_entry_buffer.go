// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/decoder/hpack_whole_entry_buffer.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

import "github.com/metacubex/naiveproxy-go/internal/base"

type HpackWholeEntryBuffer struct {
	listener           HpackWholeEntryListener
	name, value        HpackDecoderStringBuffer
	maxStringSizeBytes uint64
	maybeNameIndex     uint64
	entryType          HpackEntryType
	errorDetected      bool
}

func newHpackWholeEntryBuffer(listener HpackWholeEntryListener, maxStringSizeBytes uint64) HpackWholeEntryBuffer {
	b := HpackWholeEntryBuffer{maxStringSizeBytes: maxStringSizeBytes}
	b.setListener(listener)
	return b
}

func (b *HpackWholeEntryBuffer) setListener(listener HpackWholeEntryListener) {
	base.Check(listener != nil, "nil HPACK whole entry listener")
	b.listener = listener
}

func (b *HpackWholeEntryBuffer) setMaxStringSizeBytes(maxStringSizeBytes uint64) {
	b.maxStringSizeBytes = maxStringSizeBytes
}

func (b *HpackWholeEntryBuffer) BufferStringsIfUnbuffered() {
	b.name.BufferStringIfUnbuffered()
	b.value.BufferStringIfUnbuffered()
}

func (b *HpackWholeEntryBuffer) OnIndexedHeader(index uint64) {
	b.listener.OnIndexedHeader(index)
}

func (b *HpackWholeEntryBuffer) OnStartLiteralHeader(entryType HpackEntryType, maybeNameIndex uint64) {
	b.entryType = entryType
	b.maybeNameIndex = maybeNameIndex
}

func (b *HpackWholeEntryBuffer) OnNameStart(huffmanEncoded bool, length uint64) {
	if !b.errorDetected {
		if length > b.maxStringSizeBytes {
			b.reportError(NameTooLong)
			return
		}
		b.name.OnStart(huffmanEncoded, length)
	}
}

func (b *HpackWholeEntryBuffer) OnNameData(data []byte) {
	if !b.errorDetected && !b.name.OnData(data) {
		b.reportError(NameHuffmanError)
	}
}

func (b *HpackWholeEntryBuffer) OnNameEnd() {
	if !b.errorDetected && !b.name.OnEnd() {
		b.reportError(NameHuffmanError)
	}
}

func (b *HpackWholeEntryBuffer) OnValueStart(huffmanEncoded bool, length uint64) {
	if !b.errorDetected {
		if length > b.maxStringSizeBytes {
			b.reportError(ValueTooLong)
			return
		}
		b.value.OnStart(huffmanEncoded, length)
	}
}

func (b *HpackWholeEntryBuffer) OnValueData(data []byte) {
	if !b.errorDetected && !b.value.OnData(data) {
		b.reportError(ValueHuffmanError)
	}
}

func (b *HpackWholeEntryBuffer) OnValueEnd() {
	if b.errorDetected {
		return
	}
	if !b.value.OnEnd() {
		b.reportError(ValueHuffmanError)
		return
	}
	if b.maybeNameIndex == 0 {
		b.listener.OnLiteralNameAndValue(b.entryType, &b.name, &b.value)
		b.name.Reset()
	} else {
		b.listener.OnNameIndexAndLiteralValue(b.entryType, b.maybeNameIndex, &b.value)
	}
	b.value.Reset()
}

func (b *HpackWholeEntryBuffer) OnDynamicTableSizeUpdate(size uint64) {
	b.listener.OnDynamicTableSizeUpdate(size)
}

func (b *HpackWholeEntryBuffer) reportError(err HpackDecodingError) {
	if !b.errorDetected {
		b.errorDetected = true
		b.listener.OnHpackDecodeError(err)
		b.listener = hpackWholeEntryNoOpListener{}
	}
}
