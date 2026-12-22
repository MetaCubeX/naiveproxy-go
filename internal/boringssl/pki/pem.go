// Copyright 2010 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/pem.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"math"
	"strings"
)

const (
	pemHeaderBeginBlock = "-----BEGIN "
	pemHeaderEndBlock   = "-----END "
	pemHeaderTail       = "-----"
)

type pemType struct{ typ, header, footer string }
type PEMTokenizer struct {
	str        string
	pos        int
	blockType  string
	blockTypes []pemType
	data       string
}

func NewPEMTokenizer(str string, allowedTypes []string) *PEMTokenizer {
	t := new(PEMTokenizer)
	t.init(str, allowedTypes)
	return t
}

func (t *PEMTokenizer) BlockType() string { return t.blockType }
func (t *PEMTokenizer) Data() string      { return t.data }

func (t *PEMTokenizer) GetNext() bool {
	for t.pos != -1 {
		offset := strings.Index(t.str[t.pos:], pemHeaderBeginBlock)
		if offset < 0 {
			t.pos = -1
			return false
		}
		t.pos += offset
		it := 0
		for ; it < len(t.blockTypes); it++ {
			block := &t.blockTypes[it]
			if !StartsWith(t.str[t.pos:], block.header) {
				continue
			}
			footerPos := strings.Index(t.str[t.pos:], block.footer)
			if footerPos < 0 {
				t.pos = -1
				return false
			}
			footerPos += t.pos
			begin := t.pos + len(block.header)
			t.pos = footerPos + len(block.footer)
			t.blockType = block.typ
			if footerPos < begin || footerPos-begin > math.MaxInt32/2 {
				return false
			}
			encoded := t.str[begin:footerPos]
			var trimmed strings.Builder
			trimmed.Grow(len(encoded))
			for i := 0; i < len(encoded); i++ {
				c := encoded[i]
				if c != '\n' && c != '\r' && c != ' ' && c != '\t' {
					trimmed.WriteByte(c)
				}
			}
			if !Base64Decode(trimmed.String(), &t.data) {
				break
			}
			return true
		}
		if it == len(t.blockTypes) {
			t.pos += len(pemHeaderBeginBlock)
		}
	}
	return false
}

func (t *PEMTokenizer) init(s string, allowed []string) {
	t.str = s
	t.pos = 0
	for _, typ := range allowed {
		entry := pemType{typ, pemHeaderBeginBlock + typ + pemHeaderTail, pemHeaderEndBlock + typ + pemHeaderTail}
		t.blockTypes = append(t.blockTypes, entry)
	}
}

type PEMToken struct{ Type, Data string }

func PEMDecode(data string, allowed []string) []PEMToken {
	var results []PEMToken
	t := NewPEMTokenizer(data, allowed)
	for t.GetNext() {
		results = append(results, PEMToken{t.BlockType(), t.Data()})
	}
	return results
}

func PEMDecodeSingle(data, allowed string) (string, bool) {
	t := NewPEMTokenizer(data, []string{allowed})
	if !t.GetNext() {
		return "", false
	}
	result := t.Data()
	if t.GetNext() {
		return "", false
	}
	return result, true
}

func PEMEncode(data, typ string) string {
	var encoded string
	Base64Encode(data, &encoded)
	const chunkSize = 64
	chunks := (len(encoded) + chunkSize - 1) / chunkSize
	var out strings.Builder
	out.Grow(17 + 15 + len(typ)*2 + len(encoded) + chunks)
	out.WriteString(pemHeaderBeginBlock + typ + pemHeaderTail + "\n")
	for i, off := 0, 0; i < chunks; i, off = i+1, off+chunkSize {
		end := off + chunkSize
		if end > len(encoded) {
			end = len(encoded)
		}
		out.WriteString(encoded[off:end])
		out.WriteByte('\n')
	}
	out.WriteString(pemHeaderEndBlock + typ + pemHeaderTail + "\n")
	return out.String()
}
