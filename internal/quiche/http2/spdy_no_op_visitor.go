// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/core/spdy_no_op_visitor.{h,cc} in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/hpack"
)

type NoOpVisitor struct{ framerVisitorDefaults }

var (
	_ FramerVisitor        = NoOpVisitor{}
	_ hpack.HeadersHandler = NoOpVisitor{}
)

func (NoOpVisitor) OnError(SpdyFramerError, string)                            {}
func (v NoOpVisitor) OnHeaderFrameStart(uint32) hpack.HeadersHandler           { return v }
func (NoOpVisitor) OnHeaderFrameEnd(uint32)                                    {}
func (NoOpVisitor) OnDataFrameHeader(uint32, int, bool)                        {}
func (NoOpVisitor) OnStreamFrameData(uint32, []byte)                           {}
func (NoOpVisitor) OnStreamEnd(uint32)                                         {}
func (NoOpVisitor) OnStreamPadding(uint32, int)                                {}
func (NoOpVisitor) OnRstStream(uint32, decoder.ErrorCode)                      {}
func (NoOpVisitor) OnSetting(decoder.SettingsParameter, uint32)                {}
func (NoOpVisitor) OnPing(uint64, bool)                                        {}
func (NoOpVisitor) OnSettingsEnd()                                             {}
func (NoOpVisitor) OnSettingsAck()                                             {}
func (NoOpVisitor) OnGoAway(uint32, decoder.ErrorCode)                         {}
func (NoOpVisitor) OnHeaders(uint32, int, bool, int, uint32, bool, bool, bool) {}
func (NoOpVisitor) OnWindowUpdate(uint32, int)                                 {}
func (NoOpVisitor) OnPushPromise(uint32, uint32, bool)                         {}
func (NoOpVisitor) OnContinuation(uint32, int, bool)                           {}
func (NoOpVisitor) OnAltSvc(uint32, string, []AlternativeService)              {}
func (NoOpVisitor) OnPriority(uint32, uint32, int, bool)                       {}
func (NoOpVisitor) OnPriorityUpdate(uint32, string)                            {}
func (NoOpVisitor) OnUnknownFrame(uint32, decoder.FrameType) bool              { return true }
func (NoOpVisitor) OnUnknownFrameStart(uint32, int, decoder.FrameType, byte)   {}
func (NoOpVisitor) OnUnknownFramePayload(uint32, []byte)                       {}

func (NoOpVisitor) OnHeaderBlockStart()             {}
func (NoOpVisitor) OnHeader(string, string)         {}
func (NoOpVisitor) OnHeaderBlockEnd(uint64, uint64) {}
