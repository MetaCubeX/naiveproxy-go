// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/varint/hpack_varint_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

import (
	"math"

	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

type DecodeStatus = decoder.DecodeStatus
type DecodeBuffer = decoder.DecodeBuffer

const (
	DecodeDone       = decoder.DecodeDone
	DecodeInProgress = decoder.DecodeInProgress
	DecodeError      = decoder.DecodeError
)

type HpackVarintDecoder struct {
	value  uint64
	offset uint8
}

func (v *HpackVarintDecoder) markDone() { v.offset = math.MaxUint8 }

func (v *HpackVarintDecoder) Start(prefixValue, prefixLength uint8, db *DecodeBuffer) DecodeStatus {
	prefixMask := uint8(1<<prefixLength - 1)
	v.value = uint64(prefixValue & prefixMask)
	if v.value < uint64(prefixMask) {
		v.markDone()
		return DecodeDone
	}
	v.offset = 0
	return v.Resume(db)
}

func (v *HpackVarintDecoder) StartExtended(prefixLength uint8, db *DecodeBuffer) DecodeStatus {
	v.value = 1<<prefixLength - 1
	v.offset = 0
	return v.Resume(db)
}

func (v *HpackVarintDecoder) Resume(db *DecodeBuffer) DecodeStatus {
	const maxOffset = 63
	for v.offset < maxOffset {
		if db.Empty() {
			return DecodeInProgress
		}
		b := db.DecodeUInt8()
		summand := uint64(b & 0x7f)
		summand <<= v.offset
		v.value += summand
		if b&0x80 == 0 {
			v.markDone()
			return DecodeDone
		}
		v.offset += 7
	}
	if db.Empty() {
		return DecodeInProgress
	}
	b := db.DecodeUInt8()
	if b&0x80 == 0 {
		summand := uint64(b & 0x7f)
		if summand <= uint64(math.MaxUint64)>>v.offset {
			summand <<= v.offset
			if v.value <= math.MaxUint64-summand {
				v.value += summand
				v.markDone()
				return DecodeDone
			}
		}
	}
	v.markDone()
	return DecodeError
}

func (v *HpackVarintDecoder) Value() uint64 { return v.value }

func (v *HpackVarintDecoder) SetValue(value uint64) {
	v.markDone()
	v.value = value
}
