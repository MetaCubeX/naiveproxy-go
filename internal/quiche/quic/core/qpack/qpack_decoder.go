// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package qpack encodes and decodes QPACK header blocks and table instructions.
package qpack

type EncoderStreamErrorDelegate interface {
	OnEncoderStreamError(errorCode ErrorCode, errorMessage string)
}

type QpackDecoder struct {
	encoderStreamErrorDelegate                EncoderStreamErrorDelegate
	encoderStreamReceiver                     *EncoderStreamReceiver
	decoderStreamSender                       DecoderStreamSender
	headerTable                               *QpackDecoderHeaderTable
	blockedStreams                            map[uint32]struct{}
	maximumBlockedStreams, knownReceivedCount uint64
}

func NewQpackDecoder(maximumDynamicTableCapacity, maximumBlockedStreams uint64, encoderStreamErrorDelegate EncoderStreamErrorDelegate) *QpackDecoder {
	d := new(QpackDecoder)
	d.encoderStreamErrorDelegate = encoderStreamErrorDelegate
	d.encoderStreamReceiver = newEncoderStreamReceiver(d)
	d.decoderStreamSender = newDecoderStreamSender()
	d.headerTable = NewQpackDecoderHeaderTable()
	d.blockedStreams = make(map[uint32]struct{})
	d.maximumBlockedStreams = maximumBlockedStreams
	d.headerTable.SetMaximumDynamicTableCapacity(maximumDynamicTableCapacity)
	return d
}

func (d *QpackDecoder) Close() { d.headerTable.Close() }

func (d *QpackDecoder) OnStreamReset(streamID uint32) {
	if d.headerTable.MaximumDynamicTableCapacity() > 0 {
		d.decoderStreamSender.SendStreamCancellation(streamID)
	}
}

func (d *QpackDecoder) OnStreamBlocked(streamID uint32) bool {
	d.blockedStreams[streamID] = struct{}{}
	return uint64(len(d.blockedStreams)) <= d.maximumBlockedStreams
}

func (d *QpackDecoder) OnStreamUnblocked(streamID uint32) { delete(d.blockedStreams, streamID) }

func (d *QpackDecoder) OnDecodingCompleted(streamID uint32, requiredInsertCount uint64) {
	if requiredInsertCount > 0 {
		d.decoderStreamSender.SendHeaderAcknowledgement(streamID)
		if d.knownReceivedCount < requiredInsertCount {
			d.knownReceivedCount = requiredInsertCount
		}
	}
	if d.knownReceivedCount < d.headerTable.InsertedEntryCount() {
		d.decoderStreamSender.SendInsertCountIncrement(d.headerTable.InsertedEntryCount() - d.knownReceivedCount)
		d.knownReceivedCount = d.headerTable.InsertedEntryCount()
	}
}

func (d *QpackDecoder) OnInsertWithNameReference(isStatic bool, nameIndex uint64, value string) {
	if isStatic {
		entry := d.headerTable.LookupEntry(true, nameIndex)
		if entry == nil {
			d.OnErrorDetected(EncoderStreamInvalidStaticEntry, "Invalid static table entry.")
			return
		}
		if !d.headerTable.EntryFitsDynamicTableCapacity(entry.Name(), value) {
			d.OnErrorDetected(EncoderStreamErrorInsertingStatic, "Error inserting entry with name reference.")
			return
		}
		d.headerTable.InsertEntry(entry.Name(), value)
		return
	}
	var absoluteIndex uint64
	if !EncoderStreamRelativeIndexToAbsoluteIndex(nameIndex, d.headerTable.InsertedEntryCount(), &absoluteIndex) {
		d.OnErrorDetected(EncoderStreamInsertionInvalidRelativeIndex, "Invalid relative index.")
		return
	}
	entry := d.headerTable.LookupEntry(false, absoluteIndex)
	if entry == nil {
		d.OnErrorDetected(EncoderStreamInsertionDynamicEntryNotFound, "Dynamic table entry not found.")
		return
	}
	if !d.headerTable.EntryFitsDynamicTableCapacity(entry.Name(), value) {
		d.OnErrorDetected(EncoderStreamErrorInsertingDynamic, "Error inserting entry with name reference.")
		return
	}
	d.headerTable.InsertEntry(entry.Name(), value)
}

func (d *QpackDecoder) OnInsertWithoutNameReference(name, value string) {
	if !d.headerTable.EntryFitsDynamicTableCapacity(name, value) {
		d.OnErrorDetected(EncoderStreamErrorInsertingLiteral, "Error inserting literal entry.")
		return
	}
	d.headerTable.InsertEntry(name, value)
}

func (d *QpackDecoder) OnDuplicate(index uint64) {
	var absoluteIndex uint64
	if !EncoderStreamRelativeIndexToAbsoluteIndex(index, d.headerTable.InsertedEntryCount(), &absoluteIndex) {
		d.OnErrorDetected(EncoderStreamDuplicateInvalidRelativeIndex, "Invalid relative index.")
		return
	}
	entry := d.headerTable.LookupEntry(false, absoluteIndex)
	if entry == nil {
		d.OnErrorDetected(EncoderStreamDuplicateDynamicEntryNotFound, "Dynamic table entry not found.")
		return
	}
	if !d.headerTable.EntryFitsDynamicTableCapacity(entry.Name(), entry.Value()) {
		d.OnErrorDetected(InternalError, "Error inserting duplicate entry.")
		return
	}
	d.headerTable.InsertEntry(entry.Name(), entry.Value())
}

func (d *QpackDecoder) OnSetDynamicTableCapacity(capacity uint64) {
	if !d.headerTable.SetDynamicTableCapacity(capacity) {
		d.OnErrorDetected(EncoderStreamSetDynamicTableCapacity, "Error updating dynamic table capacity.")
	}
}

func (d *QpackDecoder) OnErrorDetected(errorCode ErrorCode, errorMessage string) {
	d.encoderStreamErrorDelegate.OnEncoderStreamError(errorCode, errorMessage)
}

func (d *QpackDecoder) CreateProgressiveDecoder(streamID uint32, maxBufferedData uint64, handler HeadersHandler) *ProgressiveDecoder {
	return newProgressiveDecoder(streamID, maxBufferedData, d, d, d.headerTable, handler)
}

func (d *QpackDecoder) SetQpackStreamSenderDelegate(delegate StreamSenderDelegate) {
	d.decoderStreamSender.setQpackStreamSenderDelegate(delegate)
}

func (d *QpackDecoder) EncoderStreamReceiver() *EncoderStreamReceiver { return d.encoderStreamReceiver }

func (d *QpackDecoder) DynamicTableEntryReferenced() bool {
	return d.headerTable.DynamicTableEntryReferenced()
}

func (d *QpackDecoder) FlushDecoderStream() { d.decoderStreamSender.Flush() }
