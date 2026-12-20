// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/decompress/zstd_decompress_internal.h in NaiveProxy v154.0.8037.49-5.

package zstd

type seqSymbol struct {
	nextState                uint16
	nbAdditionalBits, nbBits byte
	baseValue                uint32
}

type seqTable struct {
	fastMode uint32
	tableLog uint32
	cells    []seqSymbol
}

const hufDTableCapacityLog = 12

type entropyDTables struct {
	llTable, ofTable, mlTable seqTable
	// C places each header directly before its variable-sized cell array.
	llCells  [1 << llFSELog]seqSymbol
	ofCells  [1 << offFSELog]seqSymbol
	mlCells  [1 << mlFSELog]seqSymbol
	hufTable hufDTable
	rep      [repNum]uint32
}

type stage uint32

const (
	getFrameHeaderSize stage = iota
	decodeFrameHeader
	decodeBlockHeader
	decompressBlock
	decompressLastBlock
	checkChecksum
	decodeSkippableHeader
	skipFrame
)

type streamStage uint32

const (
	streamInit streamStage = iota
	streamLoadHeader
	streamRead
	streamLoad
	streamFlush
)

type litLocation uint32

const (
	notInDst litLocation = iota
	inDst
	split
)

// DStream is ZSTD_DCtx for both whole-frame and buffered decompression.
type DStream struct {
	llTptr  *seqTable
	mlTptr  *seqTable
	ofTptr  *seqTable
	hufPtr  *hufDTable
	entropy entropyDTables

	// ZSTD_DCtx::workspace is shared by Huffman and sequence table builds.
	// Keep the two typed views separate to avoid reinterpreting Go arrays.
	workspace struct {
		huf hufReadDTableWorkspace
		seq buildFSETableWorkspace
	}

	previousDstEnd   int
	history          []byte
	expected         uint64
	fParams          frameHeader
	processedCSize   uint64
	decodedSize      uint64
	bType            blockType
	stage            stage
	litEntropy       bool
	fseEntropy       bool
	xxhState         xxh64
	validateChecksum bool
	litPtr           []byte
	litSize          int
	rleSize          int

	streamStage       streamStage
	inBuff            []byte
	inPos             uint64
	maxWindowSize     uint64
	outBuff           []byte
	outStart          int
	outEnd            int
	lhSize            int
	hostageByte       bool
	noForwardProgress int

	litBuffer         []byte
	litBufferStart    int
	litBufferLocation litLocation
	litExtraBuffer    [litBufferExtraSize + wildCopyOverlength]byte
	headerBuffer      [frameHeaderSizeMax]byte
	oversizedDuration int
}
