// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/decoder/hpack_entry_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

import "math"

type nameDecoderListener struct{ listener HpackEntryDecoderListener }

func (n nameDecoderListener) OnStringStart(huffmanEncoded bool, length uint64) bool {
	n.listener.OnNameStart(huffmanEncoded, length)
	return true
}

func (n nameDecoderListener) OnStringData(data []byte) { n.listener.OnNameData(data) }
func (n nameDecoderListener) OnStringEnd()             { n.listener.OnNameEnd() }

type valueDecoderListener struct{ listener HpackEntryDecoderListener }

func (v valueDecoderListener) OnStringStart(huffmanEncoded bool, length uint64) bool {
	v.listener.OnValueStart(huffmanEncoded, length)
	return true
}

func (v valueDecoderListener) OnStringData(data []byte) { v.listener.OnValueData(data) }
func (v valueDecoderListener) OnStringEnd()             { v.listener.OnValueEnd() }

type entryDecoderState uint8

const (
	resumeDecodingType entryDecoderState = iota
	decodedType
	startDecodingName
	resumeDecodingName
	startDecodingValue
	resumeDecodingValue
)

type HpackEntryDecoder struct {
	entryTypeDecoder HpackEntryTypeDecoder
	stringDecoder    HpackStringDecoder
	state            entryDecoderState
	err              HpackDecodingError
}

func (d *HpackEntryDecoder) Start(db *DecodeBuffer, listener HpackEntryDecoderListener) DecodeStatus {
	status := d.entryTypeDecoder.Start(db)
	switch status {
	case DecodeDone:
		if d.entryTypeDecoder.Varint() > math.MaxUint32 {
			d.err = IndexVarintError
			return DecodeError
		}
		if d.entryTypeDecoder.EntryType() == IndexedHeader {
			listener.OnIndexedHeader(d.entryTypeDecoder.Varint())
			return DecodeDone
		}
		d.state = decodedType
		return d.Resume(db, listener)
	case DecodeInProgress:
		d.state = resumeDecodingType
		return status
	case DecodeError:
		d.err = IndexVarintError
		return status
	}
	return DecodeError
}

func (d *HpackEntryDecoder) Resume(db *DecodeBuffer, listener HpackEntryDecoderListener) DecodeStatus {
	var status DecodeStatus
	for {
		switch d.state {
		case resumeDecodingType:
			status = d.entryTypeDecoder.Resume(db)
			if status == DecodeError {
				d.err = IndexVarintError
			}
			if status != DecodeDone {
				return status
			}
			d.state = decodedType
			fallthrough
		case decodedType:
			if d.entryTypeDecoder.Varint() > math.MaxUint32 {
				d.err = IndexVarintError
				return DecodeError
			}
			if d.dispatchOnType(listener) {
				return DecodeDone
			}
			continue
		case startDecodingName:
			status = d.stringDecoder.Start(db, nameDecoderListener{listener})
			if status != DecodeDone {
				d.state = resumeDecodingName
				if status == DecodeError {
					d.err = NameLengthVarintError
				}
				return status
			}
			d.state = startDecodingValue
			fallthrough
		case startDecodingValue:
			status = d.stringDecoder.Start(db, valueDecoderListener{listener})
			if status == DecodeError {
				d.err = ValueLengthVarintError
			}
			if status == DecodeDone {
				return status
			}
			d.state = resumeDecodingValue
			return status
		case resumeDecodingName:
			status = d.stringDecoder.Resume(db, nameDecoderListener{listener})
			if status != DecodeDone {
				d.state = resumeDecodingName
				if status == DecodeError {
					d.err = NameLengthVarintError
				}
				return status
			}
			d.state = startDecodingValue
		case resumeDecodingValue:
			status = d.stringDecoder.Resume(db, valueDecoderListener{listener})
			if status == DecodeError {
				d.err = ValueLengthVarintError
			}
			if status == DecodeDone {
				return status
			}
			d.state = resumeDecodingValue
			return status
		}
	}
}

func (d *HpackEntryDecoder) dispatchOnType(listener HpackEntryDecoderListener) bool {
	entryType, varint := d.entryTypeDecoder.EntryType(), d.entryTypeDecoder.Varint()
	switch entryType {
	case IndexedHeader:
		listener.OnIndexedHeader(varint)
		return true
	case IndexedLiteralHeader, UnindexedLiteralHeader, NeverIndexedLiteralHeader:
		listener.OnStartLiteralHeader(entryType, varint)
		if varint == 0 {
			d.state = startDecodingName
		} else {
			d.state = startDecodingValue
		}
		return false
	case DynamicTableSizeUpdate:
		listener.OnDynamicTableSizeUpdate(varint)
		return true
	}
	return true
}
