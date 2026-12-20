// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_data_writer.cc in NaiveProxy v154.0.8037.49-5.

package core

import "github.com/metacubex/naiveproxy-go/internal/quiche/common"

type dataWriter struct {
	common.DataWriter
}

func newWriter(buffer []byte) dataWriter {
	return dataWriter{common.NewDataWriter(buffer)}
}

func (w *dataWriter) writeUFloat16(value uint64) bool {
	var result uint16
	if value < 1<<uFloat16MantissaEffectiveBits {
		result = uint16(value)
	} else if value >= uFloat16MaxValue {
		result = 0xffff
	} else {
		var exponent uint16
		for offset := uint16(16); offset > 0; offset /= 2 {
			if value >= 1<<(uFloat16MantissaBits+offset) {
				exponent += offset
				value >>= offset
			}
		}
		result = uint16(value + (uint64(exponent) << uFloat16MantissaBits))
	}
	return w.WriteUInt16(result)
}

func (w *dataWriter) writeConnectionID(id connectionID) bool {
	if id.isEmpty() {
		return true
	}
	return w.WriteBytes([]byte(id))
}

func (w *dataWriter) writeLengthPrefixedConnectionID(id connectionID) bool {
	return len(id) <= 255 && w.WriteUInt8(uint8(len(id))) && w.writeConnectionID(id)
}

func (w *dataWriter) writeRandomBytes(random *quicheRandom, length int) bool {
	dest := w.BeginWrite(length)
	if dest == nil {
		return false
	}
	if err := random.randBytes(dest); err != nil {
		return false
	}
	w.IncreaseLength(length)
	return true
}
