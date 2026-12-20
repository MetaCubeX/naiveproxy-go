// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/quic_spdy_stream_body_manager.cc in NaiveProxy v154.0.8037.49-5.

package http

import "github.com/metacubex/naiveproxy-go/internal/quiche/common"

// StreamBodyManager tracks views into the sequencer data. Non-body bytes
// following unread DATA become consumable only when that DATA is consumed.
type StreamBodyManager struct {
	fragments              common.QuicheCircularDeque[bodyFragment]
	totalBodyBytesReceived uint64
}

type bodyFragment struct {
	body                     []byte
	trailingNonBodyByteCount uint64
}

func (m *StreamBodyManager) OnNonBody(length uint64) uint64 {
	if m.fragments.Empty() {
		return length
	}
	m.fragments.Back().trailingNonBodyByteCount += length
	return 0
}

func (m *StreamBodyManager) OnBody(body []byte) {
	m.fragments.PushBack(bodyFragment{body: body})
	m.totalBodyBytesReceived += uint64(len(body))
}

func (m *StreamBodyManager) OnBodyConsumed(numBytes int) uint64 {
	var bytesToConsume uint64
	remainingBytes := numBytes
	for remainingBytes > 0 {
		if m.fragments.Empty() {
			return 0
		}
		fragment := m.fragments.Front()
		body := fragment.body
		if len(body) > remainingBytes {
			bytesToConsume += uint64(remainingBytes)
			fragment.body = body[remainingBytes:]
			return bytesToConsume
		}
		remainingBytes -= len(body)
		bytesToConsume += uint64(len(body)) + fragment.trailingNonBodyByteCount
		m.fragments.PopFront()
	}
	return bytesToConsume
}

func (m *StreamBodyManager) PeekBody(iov [][]byte) int {
	if m.fragments.Empty() {
		if len(iov) > 0 {
			iov[0] = nil
		}
		return 0
	}
	iovFilled := 0
	for iovFilled < m.fragments.Size() && iovFilled < len(iov) {
		body := m.fragments.At(iovFilled).body
		iov[iovFilled] = body
		iovFilled++
	}
	return iovFilled
}

func (m *StreamBodyManager) ReadableBytes() int {
	count := 0
	for i := 0; i < m.fragments.Size(); i++ {
		fragment := m.fragments.At(i)
		count += len(fragment.body)
	}
	return count
}

// ReadBody reports application bytes via totalBytesRead. Its return value
// also includes the trailing non-body bytes released on the sequencer.
func (m *StreamBodyManager) ReadBody(iov [][]byte, totalBytesRead *int) uint64 {
	*totalBytesRead = 0
	var bytesToConsume uint64
	if len(iov) == 0 {
		return 0
	}
	index := 0
	dest := iov[index]
	destRemaining := len(iov[index])
	for !m.fragments.Empty() {
		fragment := m.fragments.Front()
		body := fragment.body
		bytesToCopy := len(body)
		if bytesToCopy > destRemaining {
			bytesToCopy = destRemaining
		}
		if bytesToCopy > 0 {
			copy(dest[:bytesToCopy], body[:bytesToCopy])
		}
		bytesToConsume += uint64(bytesToCopy)
		*totalBytesRead += bytesToCopy

		if bytesToCopy == len(body) {
			bytesToConsume += fragment.trailingNonBodyByteCount
			m.fragments.PopFront()
		} else {
			fragment.body = body[bytesToCopy:]
		}
		if bytesToCopy == destRemaining {
			index++
			if index == len(iov) {
				break
			}
			dest = iov[index]
			destRemaining = len(iov[index])
		} else {
			dest = dest[bytesToCopy:]
			destRemaining -= bytesToCopy
		}
	}
	return bytesToConsume
}

func (m *StreamBodyManager) HasBytesToRead() bool           { return !m.fragments.Empty() }
func (m *StreamBodyManager) Clear()                         { m.fragments.Clear() }
func (m *StreamBodyManager) TotalBodyBytesReceived() uint64 { return m.totalBodyBytesReceived }
