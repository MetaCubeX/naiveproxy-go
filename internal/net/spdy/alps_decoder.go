// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/alps_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

package spdy

import (
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

type AlpsError uint8

const (
	AlpsNoError AlpsError = iota
	AlpsFramingError
	AlpsForbiddenFrame
	AlpsNotOnFrameBoundary
	AlpsSettingsWithAck
	AlpsAcceptCHInvalidStream
	AlpsAcceptCHWithFlags
	AlpsAcceptCHMalformed
)

type AcceptCH struct{ Origin, Value string }

func readUint16PrefixedStringPiece(payload, output *[]byte) bool {
	if len(*payload) < 2 {
		return false
	}
	length := uint16((*payload)[0])<<8 + uint16((*payload)[1])
	*payload = (*payload)[2:]
	if len(*payload) < int(length) {
		return false
	}
	*output = (*payload)[:length:length]
	*payload = (*payload)[length:]
	return true
}

type AlpsDecoder struct {
	settingsParser settingsParser
	acceptCHParser acceptCHParser
	decoderAdapter *http2.DecoderAdapter
}

func NewAlpsDecoder() *AlpsDecoder {
	d := &AlpsDecoder{}
	d.settingsParser = newSettingsParser()
	d.decoderAdapter = http2.NewDecoderAdapter()
	d.decoderAdapter.SetVisitor(&d.settingsParser)
	d.decoderAdapter.SetExtensionVisitor(&d.acceptCHParser)
	return d
}

func (d *AlpsDecoder) Decode(data []byte) AlpsError {
	d.decoderAdapter.ProcessInput(data)
	if d.decoderAdapter.HasError() {
		return AlpsFramingError
	}
	if d.settingsParser.forbiddenFrameReceived {
		return AlpsForbiddenFrame
	}
	if d.settingsParser.settingsAckReceived {
		return AlpsSettingsWithAck
	}
	if d.decoderAdapter.State() != http2.SPDY_READY_FOR_FRAME {
		return AlpsNotOnFrameBoundary
	}
	return d.acceptCHParser.err
}

func (d *AlpsDecoder) SettingsFrameCount() int     { return d.settingsParser.settingsFrameCount }
func (d *AlpsDecoder) Settings() http2.SettingsMap { return d.settingsParser.getSettings() }
func (d *AlpsDecoder) AcceptCH() []AcceptCH        { return d.acceptCHParser.getAcceptCH() }
func (d *AlpsDecoder) ErrorBypass() AlpsError      { return d.acceptCHParser.errorBypass }

type settingsParser struct {
	http2.NoOpVisitor
	forbiddenFrameReceived, settingsAckReceived bool
	settingsFrameCount                          int
	settings                                    http2.SettingsMap
}

func newSettingsParser() settingsParser                  { return settingsParser{settings: make(http2.SettingsMap)} }
func (s *settingsParser) getSettings() http2.SettingsMap { return s.settings }

func (s *settingsParser) OnCommonHeader(_ uint32, _ int, frameType decoder.FrameType, _ byte) {
	if frameType == decoder.Data || frameType == decoder.Headers ||
		frameType == decoder.Priority || frameType == decoder.RstStream ||
		frameType == decoder.PushPromise || frameType == decoder.Ping ||
		frameType == decoder.GoAway || frameType == decoder.WindowUpdate ||
		frameType == decoder.Continuation {
		s.forbiddenFrameReceived = true
	}
}

func (s *settingsParser) OnSettings() { s.settingsFrameCount++ }

func (s *settingsParser) OnSetting(id decoder.SettingsParameter, value uint32) {
	s.settings[id] = value
}

func (s *settingsParser) OnSettingsAck() { s.settingsAckReceived = true }

type acceptCHParser struct {
	acceptCH         []AcceptCH
	err, errorBypass AlpsError
}

func (p *acceptCHParser) getAcceptCH() []AcceptCH { return p.acceptCH }

func (p *acceptCHParser) OnSetting(decoder.SettingsParameter, uint32) {}

func (p *acceptCHParser) OnFrameHeader(streamID uint32, _ int, frameType decoder.FrameType, flags byte) bool {
	if p.err != AlpsNoError {
		return false
	}
	// kAlpsParsing and kAlpsClientHintParsing are enabled in this revision.
	switch frameType {
	case http2.AcceptCH:
		if streamID != 0 {
			p.err = AlpsAcceptCHInvalidStream
			return false
		}
		if flags != 0 {
			p.err = AlpsAcceptCHWithFlags
			return false
		}
		return true
	default:
		return false
	}
}

func (p *acceptCHParser) OnFramePayload(data []byte) {
	payload := data
	for len(payload) != 0 {
		var origin, value []byte
		if !readUint16PrefixedStringPiece(&payload, &origin) ||
			!readUint16PrefixedStringPiece(&payload, &value) {
			p.errorBypass = AlpsAcceptCHMalformed
			return
		}
		p.acceptCH = append(p.acceptCH, AcceptCH{string(origin), string(value)})
	}
}
