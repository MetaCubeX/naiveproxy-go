// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/core/http2_structures.{h,cc} in NaiveProxy v154.0.8037.49-5.

package decoder

const FrameHeaderSize = 9

type FrameHeader struct {
	PayloadLength uint32 // 24 bits on the wire.
	StreamID      uint32
	Type          FrameType
	Flags         byte
}

func (h *FrameHeader) retainFlags(validFlags byte)   { h.Flags &= validFlags }
func (h FrameHeader) HasAnyFlags(flagMask byte) bool { return h.Flags&flagMask != 0 }
func (h FrameHeader) IsEndStream() bool              { return h.Flags&FlagEndStream != 0 }
func (h FrameHeader) IsAck() bool                    { return h.Flags&FlagAck != 0 }
func (h FrameHeader) IsEndHeaders() bool             { return h.Flags&FlagEndHeaders != 0 }
func (h FrameHeader) IsPadded() bool                 { return h.Flags&FlagPadded != 0 }
func (h FrameHeader) HasPriority() bool              { return h.Flags&FlagPriority != 0 }

func (h FrameHeader) IsProbableHTTPResponse() bool {
	return h.PayloadLength == 0x485454 && // "HTT"
		h.Type == 'P' && h.Flags == '/'
}

type PriorityFields struct {
	StreamDependency uint32
	Weight           uint32
	IsExclusive      bool
}

func (*PriorityFields) encodedSize() int { return 5 }

type RstStreamFields struct{ ErrorCode ErrorCode }

func (*RstStreamFields) encodedSize() int { return 4 }

type SettingFields struct {
	Parameter SettingsParameter
	Value     uint32
}

func (*SettingFields) encodedSize() int { return 6 }

type PushPromiseFields struct{ PromisedStreamID uint32 }

func (*PushPromiseFields) encodedSize() int { return 4 }

type PingFields [8]byte

func (*PingFields) encodedSize() int { return 8 }

type GoAwayFields struct {
	LastStreamID uint32
	ErrorCode    ErrorCode
}

func (*GoAwayFields) encodedSize() int { return 8 }

type WindowUpdateFields struct{ WindowSizeIncrement uint32 }

func (*WindowUpdateFields) encodedSize() int { return 4 }

type AltSvcFields struct{ OriginLength uint16 }

func (*AltSvcFields) encodedSize() int { return 2 }

type PriorityUpdateFields struct{ PrioritizedStreamID uint32 }

func (*PriorityUpdateFields) encodedSize() int { return 4 }
