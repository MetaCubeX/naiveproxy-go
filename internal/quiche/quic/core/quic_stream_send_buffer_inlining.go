// Copyright (c) 2017 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_stream_send_buffer_inlining.cc in NaiveProxy v154.0.8037.49-5.

package core

import "bytes"

const (
	bufferedDataThreshold    = 8 * 1024
	sendBufferMaxInlinedSize = 15
)

type bufferedSliceInlining struct {
	slice  quicInlinedStringView
	offset uint64
}

func newBufferedSliceInlining(slice []byte, offset uint64) bufferedSliceInlining {
	return bufferedSliceInlining{slice: newQuicInlinedStringView(slice), offset: offset}
}

func (s *bufferedSliceInlining) interval() interval {
	return interval{s.offset, s.offset + uint64(s.slice.size())}
}

type streamPendingRetransmission struct {
	offset, length uint64
}

type streamSendBufferInlining struct {
	streamBytesWritten     uint64
	streamBytesOutstanding uint64
	bytesAcked             intervalSet
	pendingRetransmissions intervalSet
	intervalDeque          quicIntervalDeque
	streamOffset           uint64
}

func (b *streamSendBufferInlining) onStreamDataConsumed(bytesConsumed uint64) {
	b.streamBytesWritten += bytesConsumed
	b.streamBytesOutstanding += bytesConsumed
}

func (b *streamSendBufferInlining) onStreamDataAcked(offset, dataLength uint64) (newlyAckedLength uint64, ok bool) {
	if dataLength == 0 {
		return 0, true
	}
	end := offset + dataLength
	if len(b.bytesAcked) == 0 || offset >= b.bytesAcked[len(b.bytesAcked)-1].hi || b.bytesAcked.isDisjoint(interval{offset, end}) {
		if b.streamBytesOutstanding < dataLength {
			return 0, false
		}
		b.bytesAcked.addOptimizedForAppend(offset, end)
		newlyAckedLength = dataLength
		b.streamBytesOutstanding -= dataLength
		b.pendingRetransmissions.difference(offset, end)
		if !b.freeMemSlices(offset, end) {
			return newlyAckedLength, false
		}
		b.cleanUpBufferedSlices()
		return newlyAckedLength, true
	}
	if b.bytesAcked.containsRange(offset, end) {
		return 0, true
	}
	newlyAcked := intervalSet{{offset, end}}
	newlyAcked.differenceSet(b.bytesAcked)
	for _, i := range newlyAcked {
		newlyAckedLength += i.hi - i.lo
	}
	if b.streamBytesOutstanding < newlyAckedLength {
		return newlyAckedLength, false
	}
	b.streamBytesOutstanding -= newlyAckedLength
	b.bytesAcked.add(offset, end)
	b.pendingRetransmissions.difference(offset, end)
	if len(newlyAcked) == 0 {
		return newlyAckedLength, true
	}
	if !b.freeMemSlices(newlyAcked[0].lo, newlyAcked[len(newlyAcked)-1].hi) {
		return newlyAckedLength, false
	}
	b.cleanUpBufferedSlices()
	return newlyAckedLength, true
}

func (b *streamSendBufferInlining) onStreamDataLost(offset, dataLength uint64) {
	if dataLength == 0 {
		return
	}
	bytesLost := intervalSet{{offset, offset + dataLength}}
	bytesLost.differenceSet(b.bytesAcked)
	if len(bytesLost) == 0 {
		return
	}
	for _, lost := range bytesLost {
		b.pendingRetransmissions.add(lost.lo, lost.hi)
	}
}

func (b *streamSendBufferInlining) onStreamDataRetransmitted(offset, dataLength uint64) {
	if dataLength == 0 {
		return
	}
	b.pendingRetransmissions.difference(offset, offset+dataLength)
}

func (b *streamSendBufferInlining) hasPendingRetransmission() bool {
	return len(b.pendingRetransmissions) != 0
}

func (b *streamSendBufferInlining) nextPendingRetransmission() streamPendingRetransmission {
	if b.hasPendingRetransmission() {
		pending := b.pendingRetransmissions[0]
		return streamPendingRetransmission{pending.lo, pending.length()}
	}
	return streamPendingRetransmission{}
}

func (b *streamSendBufferInlining) isStreamDataOutstanding(offset, dataLength uint64) bool {
	return dataLength > 0 && !b.bytesAcked.containsRange(offset, offset+dataLength)
}

func willInline(data []byte) bool { return len(data) <= sendBufferMaxInlinedSize }

func (b *streamSendBufferInlining) saveStreamData(data []byte) {
	if willInline(data) {
		b.saveMemSlice(data)
		return
	}
	for len(data) > 0 {
		sliceLen := len(data)
		if sliceLen > streamSendBufferSliceSize {
			sliceLen = streamSendBufferSliceSize
		}
		slice := bytes.Clone(data[:sliceLen])
		b.saveMemSlice(slice)
		data = data[sliceLen:]
	}
}

// SaveMemSlice takes ownership of a non-inline slice.
func (b *streamSendBufferInlining) saveMemSlice(slice []byte) {
	if len(slice) == 0 {
		return
	}
	// The typed external slice in the view keeps its allocation alive until
	// clearSlice, in place of the separate C++ owned_slices_ owner.
	b.intervalDeque.pushBack(newBufferedSliceInlining(slice, b.streamOffset))
	b.streamOffset += uint64(len(slice))
}

func (b *streamSendBufferInlining) saveMemSliceSpan(span [][]byte) uint64 {
	var total uint64
	for _, slice := range span {
		if len(slice) == 0 {
			continue
		}
		total += uint64(len(slice))
		b.saveMemSlice(slice)
	}
	return total
}

func (b *streamSendBufferInlining) writeStreamData(offset, dataLength uint64, writer *dataWriter) bool {
	for sliceIt := b.intervalDeque.dataAt(offset); sliceIt != b.intervalDeque.dataEnd(); sliceIt.advance() {
		s := sliceIt.value()
		if dataLength == 0 || offset < s.offset {
			break
		}
		sliceOffset := offset - s.offset
		slice := s.slice.view()
		// Refuse a range that runs through an already released slice.
		if sliceOffset >= uint64(len(slice)) {
			return false
		}
		availableBytesInSlice := uint64(len(slice)) - sliceOffset
		copyLength := minBytes(dataLength, availableBytesInSlice)
		if !writer.WriteBytes(slice[sliceOffset : sliceOffset+copyLength]) {
			return false
		}
		offset += copyLength
		dataLength -= copyLength
	}
	return dataLength == 0
}

func (b *streamSendBufferInlining) freeMemSlices(start, end uint64) bool {
	d := &b.intervalDeque
	it := d.dataBegin()
	if it == d.dataEnd() || it.value().slice.empty() {
		return false
	}
	if !it.value().interval().contains(start) {
		// std::lower_bound with CompareOffset includes a slice ending
		// exactly at start. Its iterator increment updates the search hint.
		for count := d.size(); count > 0; {
			step := count / 2
			mid := it
			mid.index += step
			s := mid.value()
			if s.offset+uint64(s.slice.size()) < start {
				it = mid
				it.advance()
				count -= step + 1
			} else {
				count = step
			}
		}
	}
	if it == d.dataEnd() || it.value().slice.empty() {
		return false
	}
	for ; it != d.dataEnd(); it.advance() {
		s := it.value()
		if s.offset >= end {
			break
		}
		if !s.slice.empty() && b.bytesAcked.containsRange(s.offset, s.offset+uint64(s.slice.size())) {
			b.clearSlice(s)
		}
	}
	return true
}

func (b *streamSendBufferInlining) cleanUpBufferedSlices() {
	for !b.intervalDeque.empty() && b.intervalDeque.dataBegin().value().slice.empty() {
		b.intervalDeque.popFront()
	}
}

func (b *streamSendBufferInlining) size() int { return b.intervalDeque.size() }

func (b *streamSendBufferInlining) clearSlice(s *bufferedSliceInlining) {
	if s.slice.empty() {
		return
	}
	s.slice.clear()
}
