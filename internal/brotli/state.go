// Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/dec/state.{c,h} in NaiveProxy v154.0.8037.49-5.

package brotli

const blockSizeCap = 1 << 24

type runningState int

const (
	stUninited runningState = iota
	_                       // LARGE_WINDOW_BITS is disabled by default.
	stInitialize
	stMetablockBegin
	stMetablockHeader
	stMetablockHeader2
	stContextModes
	stCommandBegin
	stCommandInner
	stCommandPostDecodeLiterals
	stCommandPostWrapCopy
	stUncompressed
	stMetadata
	stCommandInnerWrite
	stMetablockDone
	stCommandPostWrite1
	stCommandPostWrite2
	stBeforeCompressedMetablockHeader
	stHuffmanCode0
	stHuffmanCode1
	stHuffmanCode2
	stHuffmanCode3
	stContextMap1
	stContextMap2
	stTreeGroup
	stBeforeCompressedMetablockBody
	stDone
)

type runningMetablockHeaderState int

const (
	metaNone runningMetablockHeaderState = iota
	metaEmpty
	metaNibbles
	metaSize
	metaUncompressed
	metaReserved
	metaBytes
	metaMetadata
)

type runningUncompressedState int

const (
	uncompressedNone runningUncompressedState = iota
	uncompressedWrite
)

type runningTreeGroupState int

const (
	treeGroupNone runningTreeGroupState = iota
	treeGroupLoop
)

type runningContextMapState int

const (
	cmNone runningContextMapState = iota
	cmReadPrefix
	cmHuffman
	cmDecode
	cmTransform
)

type runningHuffmanState int

const (
	hfNone runningHuffmanState = iota
	hfSimpleSize
	hfSimpleRead
	hfSimpleBuild
	hfComplex
	hfLengthSymbols
)

type runningDecodeUint8State int

const (
	decodeUint8None runningDecodeUint8State = iota
	decodeUint8Short
	decodeUint8Long
)

type runningReadBlockLengthState int

const (
	readBlockLengthNone runningReadBlockLengthState = iota
	readBlockLengthSuffix
)

// ReadSymbolCodeLengths keeps these five registers local until input runs
// short. SafeReadSymbolCodeLengths updates the arena in place.
type codeLengthState struct {
	repeatCodeLen int
	prevCodeLen   int
	symbol        int
	repeat        int
	space         uint64
}

// The C decoder points symbol_lists into symbols_lists_array. Go keeps
// the full array and adds this offset when indexing the list heads
// (negative indices in C) and links (non-negative indices).
const symbolListsOffset = huffmanMaxCodeLength + 1

type metablockHeaderArena struct {
	substateTreeGroup  runningTreeGroupState
	substateContextMap runningContextMapState
	substateHuffman    runningHuffmanState

	subLoopCounter int
	codeLengthState
	table                 [32]huffmanCode
	symbolLists           [symbolListsOffset + numCommandSymbols]uint16
	nextSymbol            [32]int
	codeLengthCodeLengths [codeLengthCodes]byte
	codeLengthHisto       [16]uint16

	htreeIndex int
	next       int // Offset within the current group's codes.

	contextIndex       int
	maxRunLengthPrefix int
	code               int
	contextMapTable    [huffmanMaxSize272]huffmanCode
}

type metablockBodyArena struct {
	distExtraBits [544]byte
	distOffset    [544]int
}

type Decoder struct {
	state        runningState
	loopCounter  int
	br           bitReader
	buffer       [8]byte
	bufferLength int

	pos                   int
	maxBackwardDistance   int
	maxDistance           int
	ringBufferSize        int
	ringBufferMask        int
	distRBIdx             int
	distRB                [4]int
	errorCode             Code
	metaBlockRemainingLen int
	ringBuffer            []byte
	htreeCommand          []huffmanCode
	contextLookup         []byte
	contextMapSlice       []byte
	distContextMapSlice   []byte

	literalHgroup          huffmanTreeGroup
	insertCopyHgroup       huffmanTreeGroup
	distanceHgroup         huffmanTreeGroup
	blockTypeTrees         []huffmanCode
	blockLenTrees          []huffmanCode
	trivialLiteralContext  bool
	distanceContext        int
	blockLength            [3]int
	blockLengthIndex       int
	numBlockTypes          [3]int
	blockTypeRB            [6]int
	distancePostfixBits    int
	numDirectDistanceCodes int
	numDistHtrees          int
	distContextMap         []byte
	literalHtree           []huffmanCode

	rbRoundtrips   uint64
	partialPosOut  uint64
	mtfUpperBound  int
	mtf            [(64 + 1) * 4]byte
	copyLength     int
	distanceCode   int
	distHtreeIndex byte
	usedInput      uint64

	substateMetablockHeader runningMetablockHeaderState
	substateUncompressed    runningUncompressedState
	substateDecodeUint8     runningDecodeUint8State
	substateReadBlockLength runningReadBlockLengthState

	newRingBufferSize      int
	isLastMetablock        bool
	isUncompressed         bool
	isMetadata             bool
	shouldWrapRingBuffer   bool
	windowBits             int
	sizeNibbles            int
	numLiteralHtrees       int
	contextMap             []byte
	contextModes           []byte
	trivialLiteralContexts [8]uint32

	// Keep the two C union members separate to avoid reinterpreting
	// the header tables as distance arrays.
	header metablockHeaderArena
	body   metablockBodyArena
}

// BrotliDecoderStateInit receives a new, zeroed state. The default allocator
// and built-in shared dictionary require no per-decoder storage in Go.
func (s *Decoder) stateInit() {
	s.br.init()
	s.state = stUninited
	s.substateMetablockHeader = metaNone
	s.substateUncompressed = uncompressedNone
	s.substateDecodeUint8 = decodeUint8None
	s.substateReadBlockLength = readBlockLengthNone
	s.distRB = [4]int{16, 15, 11, 4}
	s.mtfUpperBound = 63
}

func (s *Decoder) metablockBegin() {
	s.metaBlockRemainingLen = 0
	s.blockLength = [3]int{blockSizeCap, blockSizeCap, blockSizeCap}
	s.numBlockTypes = [3]int{1, 1, 1}
	s.blockTypeRB = [6]int{1, 0, 1, 0, 1, 0}
	s.contextMap = nil
	s.contextModes = nil
	s.distContextMap = nil
	s.contextMapSlice = nil
	s.literalHtree = nil
	s.distContextMapSlice = nil
	s.distHtreeIndex = 0
	s.contextLookup = nil
	s.literalHgroup = huffmanTreeGroup{}
	s.insertCopyHgroup = huffmanTreeGroup{}
	s.distanceHgroup = huffmanTreeGroup{}
}

func (s *Decoder) cleanupAfterMetablock() {
	s.contextModes = nil
	s.contextMap = nil
	s.distContextMap = nil
	s.contextMapSlice = nil
	s.distContextMapSlice = nil
	s.literalHgroup = huffmanTreeGroup{}
	s.insertCopyHgroup = huffmanTreeGroup{}
	s.distanceHgroup = huffmanTreeGroup{}
	s.literalHtree = nil
	s.htreeCommand = nil
}

func (s *Decoder) stateCleanup() {
	s.cleanupAfterMetablock()
	s.ringBuffer = nil
	s.blockTypeTrees = nil
	s.blockLenTrees = nil
}

func (group *huffmanTreeGroup) init(alphabetSizeMax, alphabetSizeLimit, ntrees int) {
	maxTableSize := alphabetSizeLimit + 376
	// Split the pointer table and the codes so the GC can trace the slices.
	htrees := make([][]huffmanCode, ntrees)
	codes := make([]huffmanCode, ntrees*maxTableSize)
	group.alphabetSizeMax = uint16(alphabetSizeMax)
	group.alphabetSizeLimit = uint16(alphabetSizeLimit)
	group.htrees = htrees
	group.codes = codes
}
