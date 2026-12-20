// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/decoder/hpack_string_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

import "math"

type stringDecoderState uint8

const (
	startDecodingLength stringDecoderState = iota
	decodingString
	resumeDecodingLength
)

type HpackStringDecoder struct {
	lengthDecoder  HpackVarintDecoder
	remaining      uint64
	state          stringDecoderState
	huffmanEncoded bool
}

func (d *HpackStringDecoder) Start(db *DecodeBuffer, cb HpackStringDecoderListener) DecodeStatus {
	if db.HasData() && db.Cursor()[0]&0x7f != 0x7f {
		hAndPrefix := db.DecodeUInt8()
		length := int(hAndPrefix & 0x7f)
		huffmanEncoded := hAndPrefix&0x80 == 0x80
		cb.OnStringStart(huffmanEncoded, uint64(length))
		if length <= db.Remaining() {
			cb.OnStringData(db.Cursor()[:length])
			db.AdvanceCursor(length)
			cb.OnStringEnd()
			return DecodeDone
		}
		d.huffmanEncoded = huffmanEncoded
		d.remaining = uint64(length)
		d.state = decodingString
		return d.Resume(db, cb)
	}
	d.state = startDecodingLength
	return d.Resume(db, cb)
}

func (d *HpackStringDecoder) Resume(db *DecodeBuffer, cb HpackStringDecoderListener) DecodeStatus {
	var status DecodeStatus
	for {
		switch d.state {
		case startDecodingLength:
			if !d.startDecodingLength(db, cb, &status) {
				return status
			}
			fallthrough
		case decodingString:
			return d.decodeString(db, cb)
		case resumeDecodingLength:
			if !d.resumeDecodingLength(db, cb, &status) {
				return status
			}
		}
	}
}

func (d *HpackStringDecoder) startDecodingLength(db *DecodeBuffer, cb HpackStringDecoderListener, status *DecodeStatus) bool {
	if db.Empty() {
		*status = DecodeInProgress
		d.state = startDecodingLength
		return false
	}
	hAndPrefix := db.DecodeUInt8()
	d.huffmanEncoded = hAndPrefix&0x80 == 0x80
	*status = d.lengthDecoder.Start(hAndPrefix, 7, db)
	if *status == DecodeDone {
		return d.onStringStart(cb, status)
	}
	d.state = resumeDecodingLength
	return false
}

func (d *HpackStringDecoder) resumeDecodingLength(db *DecodeBuffer, cb HpackStringDecoderListener, status *DecodeStatus) bool {
	*status = d.lengthDecoder.Resume(db)
	if *status == DecodeDone {
		d.state = decodingString
		return d.onStringStart(cb, status)
	}
	return false
}

func (d *HpackStringDecoder) onStringStart(cb HpackStringDecoderListener, status *DecodeStatus) bool {
	if d.lengthDecoder.Value() > math.MaxUint32 {
		*status = DecodeError
		return false
	}
	d.remaining = d.lengthDecoder.Value()
	cb.OnStringStart(d.huffmanEncoded, d.remaining)
	return true
}

func (d *HpackStringDecoder) decodeString(db *DecodeBuffer, cb HpackStringDecoderListener) DecodeStatus {
	n := uint64(db.Remaining())
	if n > d.remaining {
		n = d.remaining
	}
	if n > 0 {
		cb.OnStringData(db.Cursor()[:n])
		db.AdvanceCursor(int(n))
		d.remaining -= n
	}
	if d.remaining == 0 {
		cb.OnStringEnd()
		return DecodeDone
	}
	d.state = decodingString
	return DecodeInProgress
}
