// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/parser.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

// Package der reads and writes the DER values used in X.509 certificates.
package der

import bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"

// Parser's zero value is the empty Parser().
type Parser struct {
	cbs        bs.CBS
	advanceLen int
}

func NewParser(input Input) Parser {
	var p Parser
	p.cbs.Init(input)
	return p
}

func (p *Parser) PeekTagAndValue(tag *bs.Tag, out *Input) bool {
	peeker := p.cbs
	var tmpOut bs.CBS
	var headerLen int
	var tagValue bs.Tag
	if !peeker.GetAnyASN1Element(&tmpOut, &tagValue, &headerLen) || !tmpOut.Skip(headerLen) {
		return false
	}
	p.advanceLen = tmpOut.Len() + headerLen
	*tag = tagValue
	*out = tmpOut.Data()
	return true
}

func (p *Parser) Advance() bool {
	if p.advanceLen == 0 {
		return false
	}
	ret := p.cbs.Skip(p.advanceLen)
	p.advanceLen = 0
	return ret
}

func (p *Parser) RemainingBytes() []byte { return p.cbs.Data() }
func (p *Parser) HasMore() bool          { return p.cbs.Len() > 0 }

func (p *Parser) ReadRawTLV(out *Input) bool {
	var tmpOut bs.CBS
	if !p.cbs.GetAnyASN1Element(&tmpOut, nil, nil) {
		return false
	}
	*out = tmpOut.Data()
	return true
}

func (p *Parser) ReadTagAndValue(tag *bs.Tag, out *Input) bool {
	if !p.PeekTagAndValue(tag, out) {
		return false
	}
	if !p.Advance() {
		panic("advance after peek")
	}
	return true
}

func (p *Parser) ReadOptionalTagValue(tag bs.Tag, out **Input) bool {
	if !p.HasMore() {
		*out = nil
		return true
	}
	var actualTag bs.Tag
	var value Input
	if !p.PeekTagAndValue(&actualTag, &value) {
		return false
	}
	if actualTag == tag {
		if !p.Advance() {
			panic("advance after peek")
		}
		*out = &value
	} else {
		p.advanceLen = 0
		*out = nil
	}
	return true
}

func (p *Parser) ReadOptionalTag(tag bs.Tag, out *Input, present *bool) bool {
	var tmpOut *Input
	if !p.ReadOptionalTagValue(tag, &tmpOut) {
		return false
	}
	*present = tmpOut != nil
	if *present {
		*out = *tmpOut
	} else {
		*out = nil
	}
	return true
}

func (p *Parser) SkipOptionalTag(tag bs.Tag, present *bool) bool {
	var out Input
	return p.ReadOptionalTag(tag, &out, present)
}

func (p *Parser) ReadTag(tag bs.Tag, out *Input) bool {
	var actualTag bs.Tag
	var value Input
	if !p.PeekTagAndValue(&actualTag, &value) || actualTag != tag {
		return false
	}
	if !p.Advance() {
		panic("advance after peek")
	}
	*out = value
	return true
}

func (p *Parser) SkipTag(tag bs.Tag) bool {
	var out Input
	return p.ReadTag(tag, &out)
}

func (p *Parser) ReadConstructed(tag bs.Tag, out *Parser) bool {
	if tag&bs.Constructed == 0 {
		return false
	}
	var data Input
	if !p.ReadTag(tag, &data) {
		return false
	}
	*out = NewParser(data)
	return true
}

func (p *Parser) ReadSequence(out *Parser) bool { return p.ReadConstructed(bs.Sequence, out) }

func (p *Parser) ReadUint8(out *uint8) bool {
	var in Input
	if !p.ReadTag(bs.Integer, &in) {
		return false
	}
	return ParseUint8(in, out)
}

func (p *Parser) ReadUint64(out *uint64) bool {
	var in Input
	if !p.ReadTag(bs.Integer, &in) {
		return false
	}
	return ParseUint64(in, out)
}

func (p *Parser) ReadBitString() (BitString, bool) {
	var value Input
	if !p.ReadTag(bs.BitString, &value) {
		return BitString{}, false
	}
	return ParseBitString(value)
}

func (p *Parser) ReadGeneralizedTime(out *GeneralizedTime) bool {
	var value Input
	if !p.ReadTag(bs.GeneralizedTime, &value) {
		return false
	}
	return ParseGeneralizedTime(value, out)
}
