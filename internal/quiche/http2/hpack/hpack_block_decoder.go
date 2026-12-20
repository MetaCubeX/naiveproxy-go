// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/decoder/hpack_block_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

type HpackBlockDecoder struct {
	entryDecoder HpackEntryDecoder
	listener     HpackEntryDecoderListener
	beforeEntry  bool
}

func newHpackBlockDecoder(listener HpackEntryDecoderListener) HpackBlockDecoder {
	return HpackBlockDecoder{listener: listener, beforeEntry: true}
}

func (d *HpackBlockDecoder) errorCode() HpackDecodingError { return d.entryDecoder.err }

func (d *HpackBlockDecoder) Reset() { d.beforeEntry = true }

func (d *HpackBlockDecoder) Decode(db *DecodeBuffer) DecodeStatus {
	if !d.beforeEntry {
		status := d.entryDecoder.Resume(db, d.listener)
		switch status {
		case DecodeDone:
			d.beforeEntry = true
		case DecodeInProgress:
			return DecodeInProgress
		case DecodeError:
			return DecodeError
		}
	}
	for db.HasData() {
		status := d.entryDecoder.Start(db, d.listener)
		switch status {
		case DecodeDone:
			continue
		case DecodeInProgress:
			d.beforeEntry = false
			return DecodeInProgress
		case DecodeError:
			return DecodeError
		}
	}
	return DecodeDone
}
