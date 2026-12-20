// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/http2_frame_decoder_listener.{h,cc} in NaiveProxy v154.0.8037.49-5.

package decoder

// FrameDecoderListener receives views into the current DecodeBuffer. Clients
// retaining payload data after the callback must first copy it.
type FrameDecoderListener interface {
	OnFrameHeader(FrameHeader) bool
	OnDataStart(FrameHeader)
	OnDataPayload([]byte)
	OnDataEnd()
	OnHeadersStart(FrameHeader)
	OnHeadersPriority(PriorityFields)
	OnHpackFragment([]byte)
	OnHeadersEnd()
	OnPriorityFrame(FrameHeader, PriorityFields)
	OnContinuationStart(FrameHeader)
	OnContinuationEnd()
	OnPadLength(int)
	OnPadding([]byte)
	OnRstStream(FrameHeader, ErrorCode)
	OnSettingsStart(FrameHeader)
	OnSetting(SettingFields)
	OnSettingsEnd()
	OnSettingsAck(FrameHeader)
	OnPushPromiseStart(FrameHeader, PushPromiseFields, int)
	OnPushPromiseEnd()
	OnPing(FrameHeader, PingFields)
	OnPingAck(FrameHeader, PingFields)
	OnGoAwayStart(FrameHeader, GoAwayFields)
	OnGoAwayOpaqueData([]byte)
	OnGoAwayEnd()
	OnWindowUpdate(FrameHeader, uint32)
	OnAltSvcStart(FrameHeader, int, int)
	OnAltSvcOriginData([]byte)
	OnAltSvcValueData([]byte)
	OnAltSvcEnd()
	OnPriorityUpdateStart(FrameHeader, PriorityUpdateFields)
	OnPriorityUpdatePayload([]byte)
	OnPriorityUpdateEnd()
	OnUnknownStart(FrameHeader)
	OnUnknownPayload([]byte)
	OnUnknownEnd()
	OnPaddingTooLong(FrameHeader, int)
	OnFrameSizeError(FrameHeader)
}

type NoOpListener struct{}

func (NoOpListener) OnFrameHeader(FrameHeader) bool                          { return true }
func (NoOpListener) OnDataStart(FrameHeader)                                 {}
func (NoOpListener) OnDataPayload([]byte)                                    {}
func (NoOpListener) OnDataEnd()                                              {}
func (NoOpListener) OnHeadersStart(FrameHeader)                              {}
func (NoOpListener) OnHeadersPriority(PriorityFields)                        {}
func (NoOpListener) OnHpackFragment([]byte)                                  {}
func (NoOpListener) OnHeadersEnd()                                           {}
func (NoOpListener) OnPriorityFrame(FrameHeader, PriorityFields)             {}
func (NoOpListener) OnContinuationStart(FrameHeader)                         {}
func (NoOpListener) OnContinuationEnd()                                      {}
func (NoOpListener) OnPadLength(int)                                         {}
func (NoOpListener) OnPadding([]byte)                                        {}
func (NoOpListener) OnRstStream(FrameHeader, ErrorCode)                      {}
func (NoOpListener) OnSettingsStart(FrameHeader)                             {}
func (NoOpListener) OnSetting(SettingFields)                                 {}
func (NoOpListener) OnSettingsEnd()                                          {}
func (NoOpListener) OnSettingsAck(FrameHeader)                               {}
func (NoOpListener) OnPushPromiseStart(FrameHeader, PushPromiseFields, int)  {}
func (NoOpListener) OnPushPromiseEnd()                                       {}
func (NoOpListener) OnPing(FrameHeader, PingFields)                          {}
func (NoOpListener) OnPingAck(FrameHeader, PingFields)                       {}
func (NoOpListener) OnGoAwayStart(FrameHeader, GoAwayFields)                 {}
func (NoOpListener) OnGoAwayOpaqueData([]byte)                               {}
func (NoOpListener) OnGoAwayEnd()                                            {}
func (NoOpListener) OnWindowUpdate(FrameHeader, uint32)                      {}
func (NoOpListener) OnAltSvcStart(FrameHeader, int, int)                     {}
func (NoOpListener) OnAltSvcOriginData([]byte)                               {}
func (NoOpListener) OnAltSvcValueData([]byte)                                {}
func (NoOpListener) OnAltSvcEnd()                                            {}
func (NoOpListener) OnPriorityUpdateStart(FrameHeader, PriorityUpdateFields) {}
func (NoOpListener) OnPriorityUpdatePayload([]byte)                          {}
func (NoOpListener) OnPriorityUpdateEnd()                                    {}
func (NoOpListener) OnUnknownStart(FrameHeader)                              {}
func (NoOpListener) OnUnknownPayload([]byte)                                 {}
func (NoOpListener) OnUnknownEnd()                                           {}
func (NoOpListener) OnPaddingTooLong(FrameHeader, int)                       {}
func (NoOpListener) OnFrameSizeError(FrameHeader)                            {}
