// Copyright (c) 2015 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_stream_sequencer_buffer.cc in NaiveProxy v154.0.8037.49-5.

package core

import "fmt"

const (
	blockSizeBytes             = 8 * 1024
	maxNumDataIntervalsAllowed = 2 * maxPacketGap
	initialBlockCount          = 8
	blocksGrowthFactor         = 4
)

type bufferBlock [blockSizeBytes]byte

// len(blocks) is current_blocks_count_. Allocate the table of pointers
// separately from each block so a gap does not allocate its entire span.
type streamSequencerBuffer struct {
	maxBufferCapacityBytes uint64
	maxBlocksCount         uint64
	totalBytesRead         uint64
	blocks                 []*bufferBlock
	numBytesBuffered       uint64
	bytesReceived          intervalSet
}

func calculateBlockCount(maxCapacityBytes uint64) uint64 {
	return (maxCapacityBytes + blockSizeBytes - 1) / blockSizeBytes
}

func newStreamSequencerBuffer(maxCapacityBytes uint64) streamSequencerBuffer {
	b := streamSequencerBuffer{
		maxBufferCapacityBytes: maxCapacityBytes,
		maxBlocksCount:         calculateBlockCount(maxCapacityBytes),
	}
	b.clear()
	return b
}

func (b *streamSequencerBuffer) clear() {
	for i, block := range b.blocks {
		if block != nil {
			b.retireBlock(uint64(i))
		}
	}
	b.numBytesBuffered = 0
	if cap(b.bytesReceived) > 1 {
		b.bytesReceived = nil
	} else {
		b.bytesReceived = b.bytesReceived[:0]
	}
	b.bytesReceived.add(0, b.totalBytesRead)
}

func (b *streamSequencerBuffer) retireBlock(index uint64) bool {
	if b.blocks[index] == nil {
		return false
	}
	b.blocks[index] = nil
	return true
}

func (b *streamSequencerBuffer) maybeAddMoreBlocks(nextExpectedByte uint64) {
	currentBlocksCount := uint64(len(b.blocks))
	if currentBlocksCount == b.maxBlocksCount {
		return
	}
	lastByte := nextExpectedByte - 1
	var numOfBlocksNeeded uint64
	if lastByte < b.maxBufferCapacityBytes {
		numOfBlocksNeeded = max(b.getBlockIndex(lastByte)+1, initialBlockCount)
	} else {
		numOfBlocksNeeded = b.maxBlocksCount
	}
	if currentBlocksCount >= numOfBlocksNeeded {
		return
	}
	newBlockCount := blocksGrowthFactor * currentBlocksCount
	newBlockCount = min(max(newBlockCount, numOfBlocksNeeded), b.maxBlocksCount)
	newBlocks := make([]*bufferBlock, newBlockCount)
	copy(newBlocks, b.blocks)
	b.blocks = newBlocks
}

func (b *streamSequencerBuffer) onStreamData(startingOffset uint64, data []byte) (uint64, QuicErrorCode, string) {
	size := uint64(len(data))
	if size == 0 {
		return 0, qEmptyStreamFrameNoFin, "Received empty stream frame without FIN."
	}
	end := startingOffset + size
	if end > b.totalBytesRead+b.maxBufferCapacityBytes || end < startingOffset {
		return 0, qInternalError, "Received data beyond available range."
	}
	if len(b.bytesReceived) == 0 || startingOffset >= b.bytesReceived[len(b.bytesReceived)-1].hi || b.bytesReceived.isDisjoint(interval{startingOffset, end}) {
		b.bytesReceived.addOptimizedForAppend(startingOffset, end)
		if len(b.bytesReceived) >= maxNumDataIntervalsAllowed {
			return 0, qTooManyStreamDataIntervals, "Too many data intervals received for this stream."
		}
		b.maybeAddMoreBlocks(end)
		bytesCopy, errorDetails, ok := b.copyStreamData(startingOffset, data)
		if !ok {
			return 0, qStreamSequencerInvalidState, errorDetails
		}
		b.numBytesBuffered += bytesCopy
		return bytesCopy, qNoError, ""
	}
	newlyReceived := intervalSet{{startingOffset, end}}
	newlyReceived.differenceSet(b.bytesReceived)
	if len(newlyReceived) == 0 {
		return 0, qNoError, ""
	}
	b.bytesReceived.add(startingOffset, end)
	if len(b.bytesReceived) >= maxNumDataIntervalsAllowed {
		return 0, qTooManyStreamDataIntervals, "Too many data intervals received for this stream."
	}
	b.maybeAddMoreBlocks(end)
	var bytesBuffered uint64
	for _, i := range newlyReceived {
		copyOffset := i.lo
		bytesCopy, errorDetails, ok := b.copyStreamData(copyOffset, data[copyOffset-startingOffset:i.hi-startingOffset])
		if !ok {
			return bytesBuffered, qStreamSequencerInvalidState, errorDetails
		}
		bytesBuffered += bytesCopy
	}
	b.numBytesBuffered += bytesBuffered
	return bytesBuffered, qNoError, ""
}

func (b *streamSequencerBuffer) copyStreamData(offset uint64, data []byte) (uint64, string, bool) {
	var bytesCopy uint64
	for len(data) > 0 {
		writeBlockNum := b.getBlockIndex(offset)
		writeBlockOffset := b.getInBlockOffset(offset)
		currentBlocksCount := uint64(len(b.blocks))
		bytesAvail := b.getBlockCapacity(writeBlockNum) - writeBlockOffset
		if offset+bytesAvail > b.totalBytesRead+b.maxBufferCapacityBytes {
			bytesAvail = b.totalBytesRead + b.maxBufferCapacityBytes - offset
		}
		if writeBlockNum >= currentBlocksCount {
			return bytesCopy, fmt.Sprintf(
				"QuicStreamSequencerBuffer error: OnStreamData() exceed array bounds.write offset = %d write_block_num = %d current_blocks_count_ = %d", offset, writeBlockNum, currentBlocksCount), false
		}
		if b.blocks[writeBlockNum] == nil {
			b.blocks[writeBlockNum] = new(bufferBlock)
		}
		bytesToCopy := min(bytesAvail, uint64(len(data)))
		copy(b.blocks[writeBlockNum][writeBlockOffset:], data[:bytesToCopy])
		data = data[bytesToCopy:]
		offset += bytesToCopy
		bytesCopy += bytesToCopy
	}
	return bytesCopy, "", true
}

func (b *streamSequencerBuffer) readv(destIov ...[]byte) (int, QuicErrorCode, string) {
	bytesRead := 0
	for _, dest := range destIov {
		if !b.hasBytesToRead() {
			break
		}
		for len(dest) > 0 && b.hasBytesToRead() {
			blockIdx := b.nextBlockToRead()
			startOffsetInBlock := b.readOffset()
			blockCapacity := b.getBlockCapacity(blockIdx)
			bytesAvailableInBlock := min(b.readableBytes(), blockCapacity-startOffsetInBlock)
			bytesToCopy := min(bytesAvailableInBlock, uint64(len(dest)))
			if blockIdx >= uint64(len(b.blocks)) || b.blocks[blockIdx] == nil {
				return bytesRead, qStreamSequencerInvalidState, fmt.Sprintf(
					"QuicStreamSequencerBuffer error: Readv() dest == nullptr: 0 blocks_[%d] == nullptr: 1 Received frames: %s total_bytes_read_ = %d", blockIdx, b.receivedFramesDebugString(), b.totalBytesRead)
			}
			copy(dest[:bytesToCopy], b.blocks[blockIdx][startOffsetInBlock:])
			dest = dest[bytesToCopy:]
			b.numBytesBuffered -= bytesToCopy
			b.totalBytesRead += bytesToCopy
			bytesRead += int(bytesToCopy)
			if bytesToCopy == bytesAvailableInBlock && !b.retireBlockIfEmpty(blockIdx) {
				return bytesRead, qStreamSequencerInvalidState, fmt.Sprintf(
					"QuicStreamSequencerBuffer error: fail to retire block %d as the block is already released, total_bytes_read_ = %d Received frames: %s", blockIdx, b.totalBytesRead, b.receivedFramesDebugString())
			}
		}
	}
	return bytesRead, qNoError, ""
}

func (b *streamSequencerBuffer) getReadableRegions(iov [][]byte) int {
	if len(iov) == 0 {
		return 0
	}
	if b.readableBytes() == 0 {
		iov[0] = nil
		return 0
	}
	startBlockIdx := b.nextBlockToRead()
	readableOffsetEnd := b.firstMissingByte() - 1
	endBlockOffset := b.getInBlockOffset(readableOffsetEnd)
	endBlockIdx := b.getBlockIndex(readableOffsetEnd)
	readOffset := b.readOffset()
	if startBlockIdx == endBlockIdx && readOffset <= endBlockOffset {
		end := readOffset + b.readableBytes()
		iov[0] = b.blocks[startBlockIdx][readOffset:end:end]
		return 1
	}
	end := b.getBlockCapacity(startBlockIdx)
	iov[0] = b.blocks[startBlockIdx][readOffset:end:end]
	iovUsed := 1
	blockIdx := (startBlockIdx + uint64(iovUsed)) % b.maxBlocksCount
	for blockIdx != endBlockIdx && iovUsed < len(iov) {
		end = b.getBlockCapacity(blockIdx)
		iov[iovUsed] = b.blocks[blockIdx][:end:end]
		iovUsed++
		blockIdx = (startBlockIdx + uint64(iovUsed)) % b.maxBlocksCount
	}
	if iovUsed < len(iov) {
		iov[iovUsed] = b.blocks[endBlockIdx][: endBlockOffset+1 : endBlockOffset+1]
		iovUsed++
	}
	return iovUsed
}

func (b *streamSequencerBuffer) getReadableRegion() []byte {
	var iov [1][]byte
	b.getReadableRegions(iov[:])
	return iov[0]
}

func (b *streamSequencerBuffer) peekRegion(offset uint64) []byte {
	if offset < b.totalBytesRead {
		return nil
	}
	if offset >= b.firstMissingByte() {
		return nil
	}
	blockIdx := b.getBlockIndex(offset)
	blockOffset := b.getInBlockOffset(offset)
	endBlockIdx := b.getBlockIndex(b.firstMissingByte())
	var end uint64
	if blockIdx == endBlockIdx && blockOffset < b.getInBlockOffset(b.firstMissingByte()) {
		end = b.getInBlockOffset(b.firstMissingByte())
	} else {
		end = b.getBlockCapacity(blockIdx)
	}
	return b.blocks[blockIdx][blockOffset:end:end]
}

func (b *streamSequencerBuffer) markConsumed(bytesConsumed uint64) bool {
	if bytesConsumed > b.readableBytes() {
		return false
	}
	bytesToConsume := bytesConsumed
	for bytesToConsume > 0 {
		blockIdx := b.nextBlockToRead()
		offsetInBlock := b.readOffset()
		bytesAvailable := min(b.readableBytes(), b.getBlockCapacity(blockIdx)-offsetInBlock)
		bytesRead := min(bytesToConsume, bytesAvailable)
		b.totalBytesRead += bytesRead
		b.numBytesBuffered -= bytesRead
		bytesToConsume -= bytesRead
		if bytesAvailable == bytesRead {
			b.retireBlockIfEmpty(blockIdx)
		}
	}
	return true
}

func (b *streamSequencerBuffer) flushBufferedFrames() uint64 {
	prevTotalBytesRead := b.totalBytesRead
	b.totalBytesRead = b.nextExpectedByte()
	b.clear()
	return b.totalBytesRead - prevTotalBytesRead
}

func (b *streamSequencerBuffer) releaseWholeBuffer() {
	b.clear()
	b.blocks = nil
}

func (b *streamSequencerBuffer) readableBytes() uint64 {
	return b.firstMissingByte() - b.totalBytesRead
}

func (b *streamSequencerBuffer) hasBytesToRead() bool  { return b.readableBytes() > 0 }
func (b *streamSequencerBuffer) bytesConsumed() uint64 { return b.totalBytesRead }
func (b *streamSequencerBuffer) bytesBuffered() uint64 { return b.numBytesBuffered }

func (b *streamSequencerBuffer) getBlockIndex(offset uint64) uint64 {
	return offset % b.maxBufferCapacityBytes / blockSizeBytes
}

func (b *streamSequencerBuffer) getInBlockOffset(offset uint64) uint64 {
	return offset % b.maxBufferCapacityBytes % blockSizeBytes
}

func (b *streamSequencerBuffer) readOffset() uint64 {
	return b.getInBlockOffset(b.totalBytesRead)
}

func (b *streamSequencerBuffer) nextBlockToRead() uint64 {
	return b.getBlockIndex(b.totalBytesRead)
}

func (b *streamSequencerBuffer) retireBlockIfEmpty(blockIndex uint64) bool {
	if b.empty() {
		return b.retireBlock(blockIndex)
	}
	if b.getBlockIndex(b.nextExpectedByte()-1) == blockIndex {
		return true
	}
	if b.nextBlockToRead() == blockIndex {
		if len(b.bytesReceived) > 1 {
			if b.getBlockIndex(b.bytesReceived[1].lo) == blockIndex {
				return true
			}
		} else {
			return false
		}
	}
	return b.retireBlock(blockIndex)
}

func (b *streamSequencerBuffer) empty() bool {
	return len(b.bytesReceived) == 0 || len(b.bytesReceived) == 1 &&
		b.totalBytesRead > 0 && b.bytesReceived[0].hi == b.totalBytesRead
}

func (b *streamSequencerBuffer) getBlockCapacity(blockIndex uint64) uint64 {
	if blockIndex+1 == b.maxBlocksCount {
		result := b.maxBufferCapacityBytes % blockSizeBytes
		if result == 0 {
			result = blockSizeBytes
		}
		return result
	}
	return blockSizeBytes
}

func (b *streamSequencerBuffer) receivedFramesDebugString() string {
	return b.bytesReceived.toString()
}

func (b *streamSequencerBuffer) firstMissingByte() uint64 {
	if len(b.bytesReceived) == 0 || b.bytesReceived[0].lo > 0 {
		return 0
	}
	return b.bytesReceived[0].hi
}

func (b *streamSequencerBuffer) nextExpectedByte() uint64 {
	if len(b.bytesReceived) == 0 {
		return 0
	}
	return b.bytesReceived[len(b.bytesReceived)-1].hi
}
