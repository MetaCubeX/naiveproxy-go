// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/decoder/decode_http2_structures.cc in NaiveProxy v154.0.8037.49-5.

package decoder

func (h *FrameHeader) doDecode(b *DecodeBuffer) {
	h.PayloadLength = b.DecodeUInt24()
	h.Type = FrameType(b.DecodeUInt8())
	h.Flags = b.DecodeUInt8()
	h.StreamID = b.DecodeUInt31()
}

func (p *PriorityFields) doDecode(b *DecodeBuffer) {
	streamIDAndFlag := b.DecodeUInt32()
	p.StreamDependency = streamIDAndFlag & StreamIDMask
	if p.StreamDependency == streamIDAndFlag {
		p.IsExclusive = false
	} else {
		p.IsExclusive = true
	}
	p.Weight = uint32(b.DecodeUInt8()) + 1
}

func (p *RstStreamFields) doDecode(b *DecodeBuffer) { p.ErrorCode = ErrorCode(b.DecodeUInt32()) }

func (p *SettingFields) doDecode(b *DecodeBuffer) {
	p.Parameter = SettingsParameter(b.DecodeUInt16())
	p.Value = b.DecodeUInt32()
}

func (p *PushPromiseFields) doDecode(b *DecodeBuffer) { p.PromisedStreamID = b.DecodeUInt31() }

func (p *PingFields) doDecode(b *DecodeBuffer) {
	copy(p[:], b.Cursor())
	b.AdvanceCursor(len(p))
}

func (p *GoAwayFields) doDecode(b *DecodeBuffer) {
	p.LastStreamID = b.DecodeUInt31()
	p.ErrorCode = ErrorCode(b.DecodeUInt32())
}

func (p *WindowUpdateFields) doDecode(b *DecodeBuffer) { p.WindowSizeIncrement = b.DecodeUInt31() }

func (p *PriorityUpdateFields) doDecode(b *DecodeBuffer) { p.PrioritizedStreamID = b.DecodeUInt31() }

func (p *AltSvcFields) doDecode(b *DecodeBuffer) { p.OriginLength = b.DecodeUInt16() }
