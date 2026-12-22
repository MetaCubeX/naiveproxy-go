// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_progressive_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

import "math"

const valueFromStaticTable = true

type HeadersHandler interface {
	OnHeaderDecoded(name, value string)
	OnDecodingCompleted()
	OnDecodingErrorDetected(ErrorCode, string)
}

type BlockedStreamLimitEnforcer interface {
	OnStreamBlocked(streamID uint32) bool
	OnStreamUnblocked(streamID uint32)
}

type DecodingCompletedVisitor interface {
	OnDecodingCompleted(streamID uint32, requiredInsertCount uint64)
}

type ProgressiveDecoder struct {
	streamID                 uint32
	maxBufferedData          uint64
	prefixDecoder            InstructionDecoder
	instructionDecoder       InstructionDecoder
	enforcer                 BlockedStreamLimitEnforcer
	visitor                  DecodingCompletedVisitor
	headerTable              *QpackDecoderHeaderTable
	handler                  HeadersHandler
	requiredInsertCount      uint64
	base                     uint64
	requiredInsertCountSoFar uint64
	prefixDecoded            bool
	blocked                  bool
	buffer                   []byte
	decoding                 bool
	errorDetected            bool
	cancelled                bool
}

func newProgressiveDecoder(streamID uint32, maxBufferedData uint64,
	enforcer BlockedStreamLimitEnforcer, visitor DecodingCompletedVisitor,
	headerTable *QpackDecoderHeaderTable, handler HeadersHandler) *ProgressiveDecoder {
	d := new(ProgressiveDecoder)
	d.streamID = streamID
	d.maxBufferedData = maxBufferedData
	d.prefixDecoder = NewInstructionDecoder(prefixLanguage, d)
	d.instructionDecoder = NewInstructionDecoder(requestStreamLanguage, d)
	d.enforcer = enforcer
	d.visitor = visitor
	d.headerTable = headerTable
	d.handler = handler
	d.decoding = true
	return d
}

func (d *ProgressiveDecoder) Close() {
	if d.blocked && !d.cancelled {
		d.headerTable.UnregisterObserver(d.requiredInsertCount, d)
	}
	d.cancelled = true
	d.buffer = nil
}

func (d *ProgressiveDecoder) Decode(data []byte) {
	if len(data) == 0 || d.errorDetected {
		return
	}
	for !d.prefixDecoded {
		if !d.prefixDecoder.Decode(data[:1]) {
			return
		}
		data = data[1:]
		if len(data) == 0 {
			return
		}
	}
	if d.blocked {
		if d.maxBufferedData > 0 && uint64(len(d.buffer))+uint64(len(data)) > d.maxBufferedData {
			d.onError(DecompressionFailed, "Too much buffered data.")
			return
		}
		d.buffer = append(d.buffer, data...)
	} else {
		d.instructionDecoder.Decode(data)
	}
}

func (d *ProgressiveDecoder) EndHeaderBlock() {
	d.decoding = false
	if !d.blocked {
		d.finishDecoding()
	}
}

func (d *ProgressiveDecoder) OnInstructionDecoded(instruction *Instruction) bool {
	if instruction == prefixInstruction {
		return d.doPrefixInstruction()
	}
	if instruction == indexedHeaderFieldInstruction {
		return d.doIndexedHeaderFieldInstruction()
	}
	if instruction == indexedHeaderFieldPostBaseInstruction {
		return d.doIndexedHeaderFieldPostBaseInstruction()
	}
	if instruction == literalHeaderFieldNameReferenceInstruction {
		return d.doLiteralHeaderFieldNameReferenceInstruction()
	}
	if instruction == literalHeaderFieldPostBaseInstruction {
		return d.doLiteralHeaderFieldPostBaseInstruction()
	}
	return d.doLiteralHeaderFieldInstruction()
}

func (d *ProgressiveDecoder) OnInstructionDecodingError(_ InstructionErrorCode, errorMessage string) {
	d.onError(DecompressionFailed, errorMessage)
}

func (d *ProgressiveDecoder) OnInsertCountReachedThreshold() {
	d.blocked = false
	d.enforcer.OnStreamUnblocked(d.streamID)
	if len(d.buffer) > 0 {
		buffer := d.buffer
		d.buffer = nil
		if !d.instructionDecoder.Decode(buffer) {
			return
		}
	}
	if !d.decoding {
		d.finishDecoding()
	}
}

func (d *ProgressiveDecoder) Cancel() { d.cancelled = true }

func (d *ProgressiveDecoder) doIndexedHeaderFieldInstruction() bool {
	if !d.instructionDecoder.sBit {
		var absoluteIndex uint64
		if !RequestStreamRelativeIndexToAbsoluteIndex(d.instructionDecoder.varint, d.base, &absoluteIndex) {
			d.onError(DecompressionFailed, "Invalid relative index.")
			return false
		}
		if absoluteIndex >= d.requiredInsertCount {
			d.onError(DecompressionFailed, "Absolute Index must be smaller than Required Insert Count.")
			return false
		}
		if d.requiredInsertCountSoFar < absoluteIndex+1 {
			d.requiredInsertCountSoFar = absoluteIndex + 1
		}
		entry := d.headerTable.LookupEntry(false, absoluteIndex)
		if entry == nil {
			d.onError(DecompressionFailed, "Dynamic table entry already evicted.")
			return false
		}
		d.headerTable.setDynamicTableEntryReferenced()
		return d.onHeaderDecoded(!valueFromStaticTable, entry.Name(), entry.Value())
	}
	entry := d.headerTable.LookupEntry(true, d.instructionDecoder.varint)
	if entry == nil {
		d.onError(DecompressionFailed, "Static table entry not found.")
		return false
	}
	return d.onHeaderDecoded(valueFromStaticTable, entry.Name(), entry.Value())
}

func (d *ProgressiveDecoder) doIndexedHeaderFieldPostBaseInstruction() bool {
	var absoluteIndex uint64
	if !PostBaseIndexToAbsoluteIndex(d.instructionDecoder.varint, d.base, &absoluteIndex) {
		d.onError(DecompressionFailed, "Invalid post-base index.")
		return false
	}
	if absoluteIndex >= d.requiredInsertCount {
		d.onError(DecompressionFailed, "Absolute Index must be smaller than Required Insert Count.")
		return false
	}
	if d.requiredInsertCountSoFar < absoluteIndex+1 {
		d.requiredInsertCountSoFar = absoluteIndex + 1
	}
	entry := d.headerTable.LookupEntry(false, absoluteIndex)
	if entry == nil {
		d.onError(DecompressionFailed, "Dynamic table entry already evicted.")
		return false
	}
	d.headerTable.setDynamicTableEntryReferenced()
	return d.onHeaderDecoded(!valueFromStaticTable, entry.Name(), entry.Value())
}

func (d *ProgressiveDecoder) doLiteralHeaderFieldNameReferenceInstruction() bool {
	if !d.instructionDecoder.sBit {
		var absoluteIndex uint64
		if !RequestStreamRelativeIndexToAbsoluteIndex(d.instructionDecoder.varint, d.base, &absoluteIndex) {
			d.onError(DecompressionFailed, "Invalid relative index.")
			return false
		}
		if absoluteIndex >= d.requiredInsertCount {
			d.onError(DecompressionFailed, "Absolute Index must be smaller than Required Insert Count.")
			return false
		}
		if d.requiredInsertCountSoFar < absoluteIndex+1 {
			d.requiredInsertCountSoFar = absoluteIndex + 1
		}
		entry := d.headerTable.LookupEntry(false, absoluteIndex)
		if entry == nil {
			d.onError(DecompressionFailed, "Dynamic table entry already evicted.")
			return false
		}
		d.headerTable.setDynamicTableEntryReferenced()
		return d.onHeaderDecoded(!valueFromStaticTable, entry.Name(), string(d.instructionDecoder.value))
	}
	entry := d.headerTable.LookupEntry(true, d.instructionDecoder.varint)
	if entry == nil {
		d.onError(DecompressionFailed, "Static table entry not found.")
		return false
	}
	return d.onHeaderDecoded(valueFromStaticTable, entry.Name(), string(d.instructionDecoder.value))
}

func (d *ProgressiveDecoder) doLiteralHeaderFieldPostBaseInstruction() bool {
	var absoluteIndex uint64
	if !PostBaseIndexToAbsoluteIndex(d.instructionDecoder.varint, d.base, &absoluteIndex) {
		d.onError(DecompressionFailed, "Invalid post-base index.")
		return false
	}
	if absoluteIndex >= d.requiredInsertCount {
		d.onError(DecompressionFailed, "Absolute Index must be smaller than Required Insert Count.")
		return false
	}
	if d.requiredInsertCountSoFar < absoluteIndex+1 {
		d.requiredInsertCountSoFar = absoluteIndex + 1
	}
	entry := d.headerTable.LookupEntry(false, absoluteIndex)
	if entry == nil {
		d.onError(DecompressionFailed, "Dynamic table entry already evicted.")
		return false
	}
	d.headerTable.setDynamicTableEntryReferenced()
	return d.onHeaderDecoded(!valueFromStaticTable, entry.Name(), string(d.instructionDecoder.value))
}

func (d *ProgressiveDecoder) doLiteralHeaderFieldInstruction() bool {
	return d.onHeaderDecoded(!valueFromStaticTable, string(d.instructionDecoder.name), string(d.instructionDecoder.value))
}

func (d *ProgressiveDecoder) doPrefixInstruction() bool {
	if !DecodeRequiredInsertCount(d.prefixDecoder.varint, d.headerTable.MaxEntries(),
		d.headerTable.InsertedEntryCount(), &d.requiredInsertCount) {
		d.onError(DecompressionFailed, "Error decoding Required Insert Count.")
		return false
	}
	sign := d.prefixDecoder.sBit
	deltaBase := d.prefixDecoder.varint2
	if !d.deltaBaseToBase(sign, deltaBase, &d.base) {
		d.onError(DecompressionFailed, "Error calculating Base.")
		return false
	}
	d.prefixDecoded = true
	if d.requiredInsertCount > d.headerTable.InsertedEntryCount() {
		if !d.enforcer.OnStreamBlocked(d.streamID) {
			d.onError(DecompressionFailed, "Limit on number of blocked streams exceeded.")
			return false
		}
		d.blocked = true
		d.headerTable.RegisterObserver(d.requiredInsertCount, d)
	}
	return true
}

func (d *ProgressiveDecoder) onHeaderDecoded(_ bool, name, value string) bool {
	d.handler.OnHeaderDecoded(name, value)
	return true
}

func (d *ProgressiveDecoder) finishDecoding() {
	if d.errorDetected {
		return
	}
	if !d.instructionDecoder.AtInstructionBoundary() {
		d.onError(DecompressionFailed, "Incomplete header block.")
		return
	}
	if !d.prefixDecoded {
		d.onError(DecompressionFailed, "Incomplete header data prefix.")
		return
	}
	if d.requiredInsertCount != d.requiredInsertCountSoFar {
		d.onError(DecompressionFailed, "Required Insert Count too large.")
		return
	}
	d.visitor.OnDecodingCompleted(d.streamID, d.requiredInsertCount)
	d.handler.OnDecodingCompleted()
}

func (d *ProgressiveDecoder) onError(errorCode ErrorCode, errorMessage string) {
	d.errorDetected = true
	d.handler.OnDecodingErrorDetected(errorCode, errorMessage)
}

func (d *ProgressiveDecoder) deltaBaseToBase(sign bool, deltaBase uint64, base *uint64) bool {
	if sign {
		if deltaBase == math.MaxUint64 || d.requiredInsertCount < deltaBase+1 {
			return false
		}
		*base = d.requiredInsertCount - deltaBase - 1
		return true
	}
	if deltaBase > math.MaxUint64-d.requiredInsertCount {
		return false
	}
	*base = d.requiredInsertCount + deltaBase
	return true
}
