// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/http_decoder.h in NaiveProxy v154.0.8037.49-5.

package core

// A false return pauses decoding at that callback. Payload views borrow the
// input buffer. The stream sequencer keeps unread DATA alive until consumed.
type HTTPDecoderVisitor interface {
	OnError(*HTTPDecoder)
	OnMaxPushIDFrame() bool
	OnGoAwayFrame(GoAwayFrame) bool
	OnSettingsFrameStart(uint64) bool
	OnSettingsFrame(SettingsFrame) bool
	OnDataFrameStart(uint64, uint64) bool
	OnDataFramePayload([]byte) bool
	OnDataFrameEnd() bool
	OnHeadersFrameStart(uint64, uint64) bool
	OnHeadersFramePayload([]byte) bool
	OnHeadersFrameEnd() bool
	OnPriorityUpdateFrameStart(uint64) bool
	OnPriorityUpdateFrame(PriorityUpdateFrame) bool
	OnOriginFrameStart(uint64) bool
	OnOriginFrame(OriginFrame) bool
	OnAcceptCHFrameStart(uint64) bool
	OnAcceptCHFrame(AcceptCHFrame) bool
	OnWebTransportStreamFrameType(uint64, uint64)
	OnMetadataFrameStart(uint64, uint64) bool
	OnMetadataFramePayload([]byte) bool
	OnMetadataFrameEnd() bool
	OnUnknownFrameStart(FrameType, uint64, uint64) bool
	OnUnknownFramePayload([]byte) bool
	OnUnknownFrameEnd() bool
}
