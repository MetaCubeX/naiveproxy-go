// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_data_reader.cc in NaiveProxy v154.0.8037.49-5.

package core

import "github.com/metacubex/naiveproxy-go/internal/quiche/common"

type dataReader struct {
	common.DataReader
}

func newReader(data []byte) dataReader {
	return dataReader{common.NewDataReader(data)}
}

func (r *dataReader) readUFloat16(result *uint64) bool {
	var value uint16
	if !r.ReadUInt16(&value) {
		return false
	}
	*result = uint64(value)
	if *result < 1<<uFloat16MantissaEffectiveBits {
		return true
	}
	exponent := value >> uFloat16MantissaBits
	exponent--
	*result -= uint64(exponent) << uFloat16MantissaBits
	*result <<= exponent
	return true
}

func (r *dataReader) readConnectionID(id *connectionID, length uint8) bool {
	if length == 0 {
		*id = ""
		return true
	}
	if r.BytesRemaining() < int(length) {
		return false
	}
	var data []byte
	if !r.ReadStringPiece(&data, uint64(length)) {
		return false
	}
	*id = connectionID(data)
	return true
}

func (r *dataReader) readLengthPrefixedConnectionID(id *connectionID) bool {
	var connectionIDLength uint8
	if !r.ReadUInt8(&connectionIDLength) {
		return false
	}
	return r.readConnectionID(id, connectionIDLength)
}
