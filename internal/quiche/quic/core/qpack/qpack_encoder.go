// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_encoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

import (
	"fmt"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/hpack"
)

const drainingFraction float32 = 0.25

type DecoderStreamErrorDelegate interface {
	OnDecoderStreamError(code ErrorCode, message string)
}

type QpackEncoder struct {
	huffmanEncoding            HuffmanEncoding
	cookieCrumbling            CookieCrumbling
	decoderStreamErrorDelegate DecoderStreamErrorDelegate
	decoderStreamReceiver      *DecoderStreamReceiver
	encoderStreamSender        EncoderStreamSender
	headerTable                *QpackEncoderHeaderTable
	maximumBlockedStreams      uint64
	blockingManager            *BlockingManager
	headerListCount            int32
}

func NewQpackEncoder(decoderStreamErrorDelegate DecoderStreamErrorDelegate, huffmanEncoding HuffmanEncoding, cookieCrumbling CookieCrumbling) *QpackEncoder {
	e := new(QpackEncoder)
	e.huffmanEncoding = huffmanEncoding
	e.cookieCrumbling = cookieCrumbling
	e.decoderStreamErrorDelegate = decoderStreamErrorDelegate
	e.decoderStreamReceiver = newDecoderStreamReceiver(e)
	e.encoderStreamSender = newEncoderStreamSender(huffmanEncoding)
	e.headerTable = NewQpackEncoderHeaderTable()
	e.blockingManager = NewQpackBlockingManager()
	return e
}

func encodeIndexedHeaderField(isStatic bool, index uint64, referredIndices *IndexSet) InstructionWithValues {
	if !isStatic {
		referredIndices.Insert(index)
	}
	return indexedHeaderField(isStatic, index)
}

func encodeLiteralHeaderFieldWithNameReference(isStatic bool, index uint64, value string, referredIndices *IndexSet) InstructionWithValues {
	if !isStatic {
		referredIndices.Insert(index)
	}
	return literalHeaderFieldNameReference(isStatic, index, value)
}

func encodeLiteralHeaderField(name, value string) InstructionWithValues {
	return literalHeaderField(name, value)
}

func minIndex(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func (e *QpackEncoder) firstPassEncode(streamID uint64, headerList *common.HttpHeaderBlock,
	referredIndices *IndexSet, encoderStreamSentByteCount *uint64) []InstructionWithValues {
	initialEncoderStreamBufferedByteCount := e.encoderStreamSender.BufferedByteCount()
	canWriteToEncoderStream := e.encoderStreamSender.CanWrite()
	representations := make([]InstructionWithValues, 0, headerList.Len())
	knownReceivedCount := e.blockingManager.KnownReceivedCount()
	smallestNonEvictableIndex := minIndex(e.blockingManager.SmallestBlockingIndex(), knownReceivedCount)
	drainingIndex := e.headerTable.DrainingIndex(drainingFraction)
	blockingAllowed := e.blockingManager.BlockingAllowedOnStream(streamID, e.maximumBlockedStreams)

	dynamicTableInsertionBlocked := false
	blockedStreamLimitExhausted := false
	valueSplittingHeaderList := newValueSplittingHeaderList(headerList, e.cookieCrumbling)
	for it, end := valueSplittingHeaderList.begin(), valueSplittingHeaderList.end(); !it.equal(end); it.next() {
		name := it.headerField.Name
		value := it.headerField.Value
		matchResult := e.headerTable.FindHeaderField(name, value)
		switch matchResult.MatchType {
		case NameAndValue:
			if matchResult.IsStatic {
				representations = append(representations, encodeIndexedHeaderField(
					matchResult.IsStatic, matchResult.Index, referredIndices))
				break
			}
			if matchResult.Index >= drainingIndex {
				if !blockingAllowed && matchResult.Index >= knownReceivedCount {
					blockedStreamLimitExhausted = true
				} else {
					representations = append(representations, encodeIndexedHeaderField(
						matchResult.IsStatic, matchResult.Index, referredIndices))
					smallestNonEvictableIndex = minIndex(smallestNonEvictableIndex, matchResult.Index)
					e.headerTable.setDynamicTableEntryReferenced()
					break
				}
			} else {
				if !blockingAllowed {
					blockedStreamLimitExhausted = true
				} else if hpack.EntrySize(name, value) >
					e.headerTable.MaxInsertSizeWithoutEvictingGivenEntry(minIndex(smallestNonEvictableIndex, matchResult.Index)) {
					dynamicTableInsertionBlocked = true
				} else {
					if canWriteToEncoderStream {
						e.encoderStreamSender.SendDuplicate(
							AbsoluteIndexToEncoderStreamRelativeIndex(matchResult.Index, e.headerTable.InsertedEntryCount()))
						newIndex := e.headerTable.InsertEntry(name, value)
						representations = append(representations, encodeIndexedHeaderField(
							matchResult.IsStatic, newIndex, referredIndices))
						smallestNonEvictableIndex = minIndex(smallestNonEvictableIndex, matchResult.Index)
						e.headerTable.setDynamicTableEntryReferenced()
						break
					}
				}
			}

			matchResultNameOnly := e.headerTable.FindHeaderName(name)
			if matchResultNameOnly.MatchType != Name ||
				(matchResultNameOnly.IsStatic == matchResult.IsStatic &&
					matchResultNameOnly.Index == matchResult.Index) {
				representations = append(representations, encodeLiteralHeaderField(name, value))
				break
			}
			matchResult = matchResultNameOnly
			fallthrough
		case Name:
			if matchResult.IsStatic {
				if blockingAllowed && hpack.EntrySize(name, value) <=
					e.headerTable.MaxInsertSizeWithoutEvictingGivenEntry(smallestNonEvictableIndex) {
					if canWriteToEncoderStream {
						e.encoderStreamSender.SendInsertWithNameReference(matchResult.IsStatic, matchResult.Index, value)
						newIndex := e.headerTable.InsertEntry(name, value)
						representations = append(representations, encodeIndexedHeaderField(
							false, newIndex, referredIndices))
						smallestNonEvictableIndex = minIndex(smallestNonEvictableIndex, newIndex)
						break
					}
				}
				representations = append(representations, encodeLiteralHeaderFieldWithNameReference(
					matchResult.IsStatic, matchResult.Index, value, referredIndices))
				break
			}
			if !blockingAllowed {
				blockedStreamLimitExhausted = true
			} else if hpack.EntrySize(name, value) >
				e.headerTable.MaxInsertSizeWithoutEvictingGivenEntry(minIndex(smallestNonEvictableIndex, matchResult.Index)) {
				dynamicTableInsertionBlocked = true
			} else {
				if canWriteToEncoderStream {
					e.encoderStreamSender.SendInsertWithNameReference(matchResult.IsStatic,
						AbsoluteIndexToEncoderStreamRelativeIndex(matchResult.Index, e.headerTable.InsertedEntryCount()), value)
					newIndex := e.headerTable.InsertEntry(name, value)
					representations = append(representations, encodeIndexedHeaderField(
						matchResult.IsStatic, newIndex, referredIndices))
					smallestNonEvictableIndex = minIndex(smallestNonEvictableIndex, matchResult.Index)
					e.headerTable.setDynamicTableEntryReferenced()
					break
				}
			}
			if (blockingAllowed || matchResult.Index < knownReceivedCount) && matchResult.Index >= drainingIndex {
				representations = append(representations, encodeLiteralHeaderFieldWithNameReference(
					matchResult.IsStatic, matchResult.Index, value, referredIndices))
				smallestNonEvictableIndex = minIndex(smallestNonEvictableIndex, matchResult.Index)
				e.headerTable.setDynamicTableEntryReferenced()
				break
			}
			representations = append(representations, encodeLiteralHeaderField(name, value))
		case NoMatch:
			if !blockingAllowed {
				blockedStreamLimitExhausted = true
			} else if hpack.EntrySize(name, value) >
				e.headerTable.MaxInsertSizeWithoutEvictingGivenEntry(smallestNonEvictableIndex) {
				dynamicTableInsertionBlocked = true
			} else {
				if canWriteToEncoderStream {
					e.encoderStreamSender.SendInsertWithoutNameReference(name, value)
					newIndex := e.headerTable.InsertEntry(name, value)
					representations = append(representations, encodeIndexedHeaderField(
						false, newIndex, referredIndices))
					smallestNonEvictableIndex = minIndex(smallestNonEvictableIndex, newIndex)
					break
				}
			}
			representations = append(representations, encodeLiteralHeaderField(name, value))
		}
	}
	encoderStreamBufferedByteCount := e.encoderStreamSender.BufferedByteCount()
	if encoderStreamSentByteCount != nil {
		*encoderStreamSentByteCount = encoderStreamBufferedByteCount - initialEncoderStreamBufferedByteCount
	}
	if canWriteToEncoderStream {
		e.encoderStreamSender.Flush()
	}
	e.headerListCount++
	// The host has no QUIC_HISTOGRAM_COUNTS sink. Retain both decisions
	// for the entire header list, independently of later matches.
	_ = dynamicTableInsertionBlocked
	_ = blockedStreamLimitExhausted
	return representations
}

func (e *QpackEncoder) secondPassEncode(representations []InstructionWithValues, requiredInsertCount uint64) []byte {
	instructionEncoder := NewInstructionEncoder(e.huffmanEncoding)
	var encodedHeaders []byte
	instructionEncoder.Encode(prefix(EncodeRequiredInsertCount(requiredInsertCount, e.headerTable.MaxEntries())), &encodedHeaders)
	base := requiredInsertCount
	for i := range representations {
		representation := &representations[i]
		if (representation.instruction == indexedHeaderFieldInstruction ||
			representation.instruction == literalHeaderFieldNameReferenceInstruction) &&
			!representation.sBit {
			representation.varint = AbsoluteIndexToRequestStreamRelativeIndex(representation.varint, base)
		}
		instructionEncoder.Encode(*representation, &encodedHeaders)
	}
	return encodedHeaders
}

func (e *QpackEncoder) EncodeHeaderList(streamID uint64, headerList *common.HttpHeaderBlock, encoderStreamSentByteCount *uint64) []byte {
	referredIndices := NewIndexSet()
	representations := e.firstPassEncode(streamID, headerList, &referredIndices, encoderStreamSentByteCount)
	var requiredInsertCount uint64
	if !referredIndices.Empty() {
		requiredInsertCount = requiredInsertCountForIndices(referredIndices)
		e.blockingManager.OnHeaderBlockSent(streamID, referredIndices, requiredInsertCount)
	}
	return e.secondPassEncode(representations, requiredInsertCount)
}

func (e *QpackEncoder) SetMaximumDynamicTableCapacity(maximumDynamicTableCapacity uint64) bool {
	return e.headerTable.SetMaximumDynamicTableCapacity(maximumDynamicTableCapacity)
}

func (e *QpackEncoder) SetDynamicTableCapacity(dynamicTableCapacity uint64) {
	e.encoderStreamSender.SendSetDynamicTableCapacity(dynamicTableCapacity)
	e.headerTable.SetDynamicTableCapacity(dynamicTableCapacity)
}

func (e *QpackEncoder) SetMaximumBlockedStreams(maximumBlockedStreams uint64) bool {
	if maximumBlockedStreams < e.maximumBlockedStreams {
		return false
	}
	e.maximumBlockedStreams = maximumBlockedStreams
	return true
}

func (e *QpackEncoder) OnInsertCountIncrement(increment uint64) {
	if increment == 0 {
		e.OnErrorDetected(DecoderStreamInvalidZeroIncrement, "Invalid increment value 0.")
		return
	}
	if !e.blockingManager.OnInsertCountIncrement(increment) {
		e.OnErrorDetected(DecoderStreamIncrementOverflow, "Insert Count Increment instruction causes overflow.")
	}
	if e.blockingManager.KnownReceivedCount() > e.headerTable.InsertedEntryCount() {
		e.OnErrorDetected(DecoderStreamImpossibleInsertCount, fmt.Sprintf(
			"Increment value %d raises known received count to %d exceeding inserted entry count %d",
			increment, e.blockingManager.KnownReceivedCount(), e.headerTable.InsertedEntryCount()))
	}
}

func (e *QpackEncoder) OnHeaderAcknowledgement(streamID uint64) {
	if !e.blockingManager.OnHeaderAcknowledgement(streamID) {
		e.OnErrorDetected(DecoderStreamIncorrectAcknowledgement, fmt.Sprintf(
			"Header Acknowledgement received for stream %d with no outstanding header blocks.", streamID))
	}
}

func (e *QpackEncoder) OnStreamCancellation(streamID uint64) {
	e.blockingManager.OnStreamCancellation(streamID)
}

func (e *QpackEncoder) OnErrorDetected(code ErrorCode, message string) {
	e.decoderStreamErrorDelegate.OnDecoderStreamError(code, message)
}

func (e *QpackEncoder) SetStreamSenderDelegate(delegate StreamSenderDelegate) {
	e.encoderStreamSender.setQpackStreamSenderDelegate(delegate)
}

func (e *QpackEncoder) DecoderStreamReceiver() *DecoderStreamReceiver { return e.decoderStreamReceiver }

func (e *QpackEncoder) DynamicTableEntryReferenced() bool {
	return e.headerTable.DynamicTableEntryReferenced()
}

func (e *QpackEncoder) MaximumBlockedStreams() uint64 { return e.maximumBlockedStreams }

func (e *QpackEncoder) MaximumDynamicTableCapacity() uint64 {
	return e.headerTable.MaximumDynamicTableCapacity()
}
