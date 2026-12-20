// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/hpack_encoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

import (
	"math"
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

type representationIterator struct {
	// Slices carry both the beginning and the end of each range.
	pseudoBegin, regularBegin common.Headers
}

func newRepresentationIterator(pseudoHeaders, regularHeaders common.Headers) representationIterator {
	return representationIterator{pseudoBegin: pseudoHeaders, regularBegin: regularHeaders}
}

func (it *representationIterator) hasNext() bool {
	return len(it.pseudoBegin) != 0 || len(it.regularBegin) != 0
}

func (it *representationIterator) next() common.Header {
	if len(it.pseudoBegin) != 0 {
		header := it.pseudoBegin[0]
		it.pseudoBegin = it.pseudoBegin[1:]
		return header
	} else {
		header := it.regularBegin[0]
		it.regularBegin = it.regularBegin[1:]
		return header
	}
}

func noOpListener(name, value string) {}

func defaultPolicy(name, value string) bool {
	if name == "" {
		return false
	}
	if name[0] == ':' {
		return name == ":authority"
	}
	return true
}

type HpackEncoder struct {
	headerTable                 *HpackHeaderTable
	outputStream                HpackOutputStream
	tableSizeUpperBound         uint64
	minTableSizeSettingReceived uint64
	listener                    func(name, value string)
	shouldIndex                 func(name, value string) bool
	enableDynamicTable          bool
	enableHuffman               bool
	shouldEmitTableSize         bool
	crumbleCookies              bool
}

func NewHpackEncoder() *HpackEncoder {
	return &HpackEncoder{
		headerTable:                 NewHpackHeaderTable(),
		tableSizeUpperBound:         math.MaxUint64,
		minTableSizeSettingReceived: math.MaxUint64,
		listener:                    noOpListener,
		shouldIndex:                 defaultPolicy,
		enableDynamicTable:          true,
		enableHuffman:               true,
		crumbleCookies:              true,
	}
}

func (e *HpackEncoder) CurrentHeaderTableSizeSetting() uint64 {
	return e.headerTable.SettingsSizeBound()
}

func (e *HpackEncoder) SetIndexingPolicy(policy func(string, string) bool) {
	e.shouldIndex = policy
}

func (e *HpackEncoder) SetHeaderListener(listener func(string, string)) {
	e.listener = listener
}

func (e *HpackEncoder) DisableCompression() {
	e.enableDynamicTable = false
	e.enableHuffman = false
}

func (e *HpackEncoder) DisableHuffman() { e.enableHuffman = false }

func (e *HpackEncoder) DisableCookieCrumbling() { e.crumbleCookies = false }

func (e *HpackEncoder) GetDynamicTableSize() uint64 { return e.headerTable.Size() }

func (e *HpackEncoder) EncodeHeaderBlock(headerSet *common.HttpHeaderBlock) []byte {
	var pseudoHeaders, regularHeaders common.Headers
	crumbleCookies := e.crumbleCookies
	headerSet.ForEach(func(name, value string) {
		header := common.Header{Name: name, Value: value}
		if name == "cookie" {
			if crumbleCookies {
				cookieToCrumbs(header, &regularHeaders)
			} else {
				regularHeaders = append(regularHeaders, header)
			}
		} else if name != "" && name[0] == ':' {
			pseudoHeaders = append(pseudoHeaders, header)
		} else {
			regularHeaders = append(regularHeaders, header)
		}
	})
	iter := newRepresentationIterator(pseudoHeaders, regularHeaders)
	return e.encodeRepresentations(&iter)
}

func (e *HpackEncoder) ApplyHeaderTableSizeSetting(sizeSetting uint64) {
	if sizeSetting == e.headerTable.SettingsSizeBound() && sizeSetting <= e.tableSizeUpperBound {
		return
	}
	if sizeSetting < e.headerTable.SettingsSizeBound() {
		if sizeSetting < e.minTableSizeSettingReceived {
			e.minTableSizeSettingReceived = sizeSetting
		}
	}
	e.headerTable.SetSettingsHeaderTableSize(sizeSetting)
	if sizeSetting > e.tableSizeUpperBound {
		e.headerTable.SetMaxSize(e.tableSizeUpperBound)
	}
	e.shouldEmitTableSize = true
}

func (e *HpackEncoder) encodeRepresentations(iter *representationIterator) []byte {
	e.maybeEmitTableSize()
	for iter.hasNext() {
		header := iter.next()
		e.listener(header.Name, header.Value)
		if e.enableDynamicTable {
			index := e.headerTable.GetByNameAndValue(header.Name, header.Value)
			if index != HpackEntryNotFound {
				e.emitIndex(index)
			} else if e.shouldIndex(header.Name, header.Value) {
				e.emitIndexedLiteral(header)
			} else {
				e.emitNonIndexedLiteral(header)
			}
		} else {
			e.emitNonIndexedLiteral(header)
		}
	}
	return e.outputStream.TakeString()
}

func (e *HpackEncoder) SetHeaderTableSizeBound(maxSize uint64) {
	e.tableSizeUpperBound = maxSize
	e.enableDynamicTable = e.tableSizeUpperBound != 0
	newDynamicTableSize := e.headerTable.SettingsSizeBound()
	if e.tableSizeUpperBound < newDynamicTableSize {
		newDynamicTableSize = e.tableSizeUpperBound
	}
	if e.headerTable.MaxSize() != newDynamicTableSize {
		e.headerTable.SetMaxSize(newDynamicTableSize)
		e.shouldEmitTableSize = true
	}
}

func (e *HpackEncoder) emitIndex(index uint64) {
	e.outputStream.AppendPrefix(IndexedOpcode)
	e.outputStream.AppendUint32(uint32(index))
}

func (e *HpackEncoder) emitIndexedLiteral(representation common.Header) {
	e.outputStream.AppendPrefix(LiteralIncrementalIndexOpcode)
	e.emitLiteral(representation)
	e.headerTable.TryAddEntry(representation.Name, representation.Value)
}

func (e *HpackEncoder) emitNonIndexedLiteral(representation common.Header) {
	e.outputStream.AppendPrefix(LiteralNoIndexOpcode)
	nameIndex := e.headerTable.GetByName(representation.Name)
	if e.enableDynamicTable && nameIndex != HpackEntryNotFound {
		e.outputStream.AppendUint32(uint32(nameIndex))
	} else {
		e.outputStream.AppendUint32(0)
		e.emitString(representation.Name)
	}
	e.emitString(representation.Value)
}

func (e *HpackEncoder) emitLiteral(representation common.Header) {
	nameIndex := e.headerTable.GetByName(representation.Name)
	if nameIndex != HpackEntryNotFound {
		e.outputStream.AppendUint32(uint32(nameIndex))
	} else {
		e.outputStream.AppendUint32(0)
		e.emitString(representation.Name)
	}
	e.emitString(representation.Value)
}

func (e *HpackEncoder) emitString(str string) {
	encodedSize := len(str)
	if e.enableHuffman {
		encodedSize = HuffmanSize(str)
	}
	if encodedSize < len(str) {
		e.outputStream.AppendPrefix(StringLiteralHuffmanEncoded)
		e.outputStream.AppendUint32(uint32(encodedSize))
		HuffmanEncode(str, encodedSize, e.outputStream.MutableString())
	} else {
		e.outputStream.AppendPrefix(StringLiteralIdentityEncoded)
		e.outputStream.AppendUint32(uint32(len(str)))
		e.outputStream.AppendBytes(str)
	}
}

func (e *HpackEncoder) maybeEmitTableSize() {
	if !e.shouldEmitTableSize {
		return
	}
	targetSize := e.CurrentHeaderTableSizeSetting()
	if targetSize > e.tableSizeUpperBound {
		targetSize = e.tableSizeUpperBound
	}
	if e.minTableSizeSettingReceived < targetSize {
		e.outputStream.AppendPrefix(HeaderTableSizeUpdateOpcode)
		e.outputStream.AppendUint32(uint32(e.minTableSizeSettingReceived))
	}
	e.outputStream.AppendPrefix(HeaderTableSizeUpdateOpcode)
	e.outputStream.AppendUint32(uint32(targetSize))
	e.minTableSizeSettingReceived = math.MaxUint64
	e.shouldEmitTableSize = false
}

func cookieToCrumbs(cookie common.Header, out *common.Headers) {
	cookieValue := strings.Trim(cookie.Value, " \t")
	for pos := 0; ; {
		end := strings.IndexByte(cookieValue[pos:], ';')
		if end == -1 {
			*out = append(*out, common.Header{Name: cookie.Name, Value: cookieValue[pos:]})
			break
		}
		end += pos
		*out = append(*out, common.Header{Name: cookie.Name, Value: cookieValue[pos:end]})
		pos = end + 1
		if pos != len(cookieValue) && cookieValue[pos] == ' ' {
			pos++
		}
	}
}

func decomposeRepresentation(headerField common.Header, out *common.Headers) {
	pieces := strings.Split(headerField.Value, "\x00")
	for _, piece := range pieces {
		*out = append(*out, common.Header{Name: headerField.Name, Value: piece})
	}
}

type ProgressiveEncoder interface {
	HasNext() bool
	Next(maxEncodedBytes int) []byte
}

type encoderator struct {
	encoder  *HpackEncoder
	headerIt representationIterator
	hasNext  bool
}

func newEncoderator(headerSet *common.HttpHeaderBlock, encoder *HpackEncoder) *encoderator {
	p := &encoderator{encoder: encoder, hasNext: true}
	var pseudoHeaders, regularHeaders common.Headers
	headerSet.ForEach(func(name, value string) {
		header := common.Header{Name: name, Value: value}
		if name == "cookie" {
			if p.encoder.crumbleCookies {
				cookieToCrumbs(header, &regularHeaders)
			} else {
				regularHeaders = append(regularHeaders, header)
			}
		} else if name != "" && name[0] == ':' {
			pseudoHeaders = append(pseudoHeaders, header)
		} else {
			regularHeaders = append(regularHeaders, header)
		}
	})
	p.headerIt = newRepresentationIterator(pseudoHeaders, regularHeaders)
	p.encoder.maybeEmitTableSize()
	return p
}

func newEncoderatorFromRepresentations(representations common.Headers, encoder *HpackEncoder) *encoderator {
	p := &encoderator{encoder: encoder, hasNext: true}
	var pseudoHeaders, regularHeaders common.Headers
	for _, header := range representations {
		if header.Name == "cookie" {
			if p.encoder.crumbleCookies {
				cookieToCrumbs(header, &regularHeaders)
			} else {
				decomposeRepresentation(header, &regularHeaders)
			}
		} else if header.Name != "" && header.Name[0] == ':' {
			pseudoHeaders = append(pseudoHeaders, header)
		} else {
			regularHeaders = append(regularHeaders, header)
		}
	}
	p.headerIt = newRepresentationIterator(pseudoHeaders, regularHeaders)
	p.encoder.maybeEmitTableSize()
	return p
}

func (p *encoderator) HasNext() bool { return p.hasNext }

func (p *encoderator) Next(maxEncodedBytes int) []byte {
	// Sample the table policy once per fragment, before invoking listeners.
	enableDynamicTable := p.encoder.enableDynamicTable
	for p.headerIt.hasNext() && p.encoder.outputStream.Size() <= maxEncodedBytes {
		header := p.headerIt.next()
		p.encoder.listener(header.Name, header.Value)
		if enableDynamicTable {
			index := p.encoder.headerTable.GetByNameAndValue(header.Name, header.Value)
			if index != HpackEntryNotFound {
				p.encoder.emitIndex(index)
			} else if p.encoder.shouldIndex(header.Name, header.Value) {
				p.encoder.emitIndexedLiteral(header)
			} else {
				p.encoder.emitNonIndexedLiteral(header)
			}
		} else {
			p.encoder.emitNonIndexedLiteral(header)
		}
	}
	p.hasNext = p.encoder.outputStream.Size() > maxEncodedBytes
	return p.encoder.outputStream.BoundedTakeString(maxEncodedBytes)
}

func (e *HpackEncoder) EncodeHeaderSet(headerSet *common.HttpHeaderBlock) ProgressiveEncoder {
	return newEncoderator(headerSet, e)
}

func (e *HpackEncoder) EncodeRepresentations(representations common.Headers) ProgressiveEncoder {
	return newEncoderatorFromRepresentations(representations, e)
}
