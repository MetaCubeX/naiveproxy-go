// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/common/fse.h in NaiveProxy v154.0.8037.49-5.

package zstd

const (
	fseMaxSymbolValue      = 255
	fseMinTableLog         = 5
	fseTableLogAbsoluteMax = 15
)

type fseDState struct {
	state uint64
	table *[1 << fseWeightTableLog]fseEntry
}

type fseEntry struct {
	newState       uint16
	symbol, nbBits byte
}

type fseTable struct {
	tableLog uint16
	fastMode uint16
	table    [1 << fseWeightTableLog]fseEntry // HUF_readStats calls FSE_decompress with maxLog 6.
}

func (dt *fseTable) initDState(bitD *bitDStream) fseDState {
	var s fseDState
	s.state = bitD.readBits(uint32(dt.tableLog))
	bitD.reload()
	s.table = &dt.table
	return s
}

func (s *fseDState) decodeSymbol(bitD *bitDStream) byte {
	dInfo := s.table[s.state]
	nbBits := uint32(dInfo.nbBits)
	symbol := dInfo.symbol
	lowBits := bitD.readBits(nbBits)
	s.state = uint64(dInfo.newState) + lowBits
	return symbol
}

func (s *fseDState) decodeSymbolFast(bitD *bitDStream) byte {
	dInfo := s.table[s.state]
	nbBits := uint32(dInfo.nbBits)
	symbol := dInfo.symbol
	lowBits := bitD.readBitsFast(nbBits)
	s.state = uint64(dInfo.newState) + lowBits
	return symbol
}

func fseTableStep(tableSize int) int {
	return (tableSize >> 1) + (tableSize >> 3) + 3
}
