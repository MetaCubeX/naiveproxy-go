// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/hpack_decoder_adapter.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

const maxDecodeBufferSizeBytes = 32 * 1024

type HeadersHandler interface {
	OnHeaderBlockStart()
	OnHeader(name, value string)
	OnHeaderBlockEnd(currentHeaderBlockUncompressedBytes, compressedBytes uint64)
}

type HpackDecoderAdapter struct {
	listenerAdapter          listenerAdapter
	hpackDecoder             *HpackDecoder
	maxDecodeBufferSizeBytes uint64
	maxHeaderBlockBytes      uint64
	headerBlockStarted       bool
	err                      HpackDecodingError
}

func NewHpackDecoderAdapter() *HpackDecoderAdapter {
	a := &HpackDecoderAdapter{listenerAdapter: newListenerAdapter()}
	a.hpackDecoder = NewHpackDecoder(&a.listenerAdapter, maxDecodeBufferSizeBytes)
	a.maxDecodeBufferSizeBytes = maxDecodeBufferSizeBytes
	return a
}

func (a *HpackDecoderAdapter) ApplyHeaderTableSizeSetting(size uint32) {
	a.hpackDecoder.ApplyHeaderTableSizeSetting(size)
}

func (a *HpackDecoderAdapter) GetCurrentHeaderTableSizeSetting() uint64 {
	return a.hpackDecoder.GetCurrentHeaderTableSizeSetting()
}

func (a *HpackDecoderAdapter) GetDynamicTableSize() uint64 {
	return a.hpackDecoder.GetDynamicTableSize()
}

func (a *HpackDecoderAdapter) ErrorCode() HpackDecodingError { return a.err }

func (a *HpackDecoderAdapter) CurrentHeaderBlockUncompressedBytes() uint64 {
	return a.listenerAdapter.currentHeaderBlockUncompressedBytes
}

func (a *HpackDecoderAdapter) HandleControlFrameHeadersStart(handler HeadersHandler) {
	a.listenerAdapter.setHandler(handler)
}

func (a *HpackDecoderAdapter) HandleControlFrameHeadersData(headersData []byte) bool {
	headersDataLength := uint64(len(headersData))
	if !a.headerBlockStarted {
		a.headerBlockStarted = true
		if !a.hpackDecoder.StartDecodingBlock() {
			a.headerBlockStarted = false
			a.err = a.hpackDecoder.ErrorCode()
			return false
		}
	}
	if headersDataLength > 0 {
		if headersDataLength > a.maxDecodeBufferSizeBytes {
			a.err = FragmentTooLong
			return false
		}
		a.listenerAdapter.addToTotalHpackBytes(headersDataLength)
		if a.maxHeaderBlockBytes != 0 && a.listenerAdapter.totalHpackBytes > a.maxHeaderBlockBytes {
			a.err = CompressedHeaderSizeExceedsLimit
			return false
		}
		db := decoder.New(headersData)
		ok := a.hpackDecoder.DecodeFragment(&db)
		if !ok {
			a.err = a.hpackDecoder.ErrorCode()
		}
		return ok
	}
	return true
}

func (a *HpackDecoderAdapter) HandleControlFrameHeadersComplete() bool {
	if !a.hpackDecoder.EndDecodingBlock() {
		a.err = a.hpackDecoder.ErrorCode()
		return false
	}
	a.headerBlockStarted = false
	return true
}

func (a *HpackDecoderAdapter) SetMaxDecodeBufferSizeBytes(size uint64) {
	a.maxDecodeBufferSizeBytes = size
	a.hpackDecoder.SetMaxStringSizeBytes(size)
}

func (a *HpackDecoderAdapter) SetMaxHeaderBlockBytes(size uint64) { a.maxHeaderBlockBytes = size }

type listenerAdapter struct {
	handler                             HeadersHandler
	totalHpackBytes                     uint64
	currentHeaderBlockUncompressedBytes uint64
}

func newListenerAdapter() listenerAdapter { return listenerAdapter{handler: noOpHeadersHandler{}} }

func (l *listenerAdapter) setHandler(handler HeadersHandler) {
	base.Check(handler != nil, "nil HPACK headers handler")
	l.handler = handler
}

func (l *listenerAdapter) OnHeaderListStart() {
	l.totalHpackBytes = 0
	l.currentHeaderBlockUncompressedBytes = 0
	l.handler.OnHeaderBlockStart()
}

func (l *listenerAdapter) OnHeader(name, value string) {
	l.currentHeaderBlockUncompressedBytes += uint64(len(name) + len(value))
	l.handler.OnHeader(name, value)
}

func (l *listenerAdapter) OnHeaderListEnd() {
	l.handler.OnHeaderBlockEnd(l.currentHeaderBlockUncompressedBytes, l.totalHpackBytes)
	l.handler = noOpHeadersHandler{}
}

func (l *listenerAdapter) OnHeaderErrorDetected(message string) {}

func (l *listenerAdapter) addToTotalHpackBytes(delta uint64) { l.totalHpackBytes += delta }
