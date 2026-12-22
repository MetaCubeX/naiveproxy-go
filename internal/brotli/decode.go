// Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/dec/decode.c in NaiveProxy v154.0.8037.49-5.

// Package brotli decodes Brotli streams for compressed certificates and proxy
// preambles.
package brotli

type Code int
type Result int

const (
	ResultError Result = iota
	ResultSuccess
	ResultNeedsMoreInput
	ResultNeedsMoreOutput
)

const (
	success    = decoder_SUCCESS
	needInput  = decoder_NEEDS_MORE_INPUT
	needOutput = decoder_NEEDS_MORE_OUTPUT
)

// CreateInstance uses the default allocator and statically initialized tables.
func CreateInstance() *Decoder {
	state := new(Decoder)
	state.stateInit()
	return state
}

func (s *Decoder) saveErrorCode(code Code, consumed int) Result {
	s.errorCode = code
	s.usedInput += uint64(consumed)
	if s.bufferLength != 0 && s.br.getAvailIn() == 0 {
		s.bufferLength = 0
	}
	// Leave no reference or offset into the caller's input between calls.
	s.br.setInput(nil, 0)
	switch code {
	case success:
		return ResultSuccess
	case needInput:
		return ResultNeedsMoreInput
	case needOutput:
		return ResultNeedsMoreOutput
	default:
		return ResultError
	}
}

func Decompress(input, output []byte) (int, Result) {
	var s Decoder
	s.stateInit()
	_, _, result := s.DecompressStream(input, output)
	decodedSize := int(s.partialPosOut)
	s.stateCleanup()
	if result != ResultSuccess {
		result = ResultError
	}
	return decodedSize, result
}

// DecompressStream consumes only the current stream, leaving any following
// bytes with the caller. The input and output can be reused on return.
func (s *Decoder) DecompressStream(input, output []byte) (used, written int, status Result) {
	result := success
	br := &s.br
	if s.errorCode < 0 {
		return 0, 0, ResultError
	}
	out := output
	if s.bufferLength == 0 {
		br.setInput(input, 0)
	} else {
		result = needInput
		br.setInput(s.buffer[:s.bufferLength], 0)
	}

	for {
		if result != success {
			if result == needInput {
				if s.ringBuffer != nil {
					if inter := s.writeRingBuffer(&out, true); inter < 0 {
						result = inter
						break
					}
				}
				if s.bufferLength != 0 {
					if br.getAvailIn() == 0 {
						s.bufferLength = 0
						result = success
						br.setInput(input, used)
						continue
					} else if used != len(input) {
						result = success
						if s.bufferLength >= len(s.buffer) {
							result = decoder_ERROR_UNREACHABLE
							break
						}
						s.buffer[s.bufferLength] = input[used]
						s.bufferLength++
						br.setInput(s.buffer[:s.bufferLength], 0)
						used++
						continue
					}
					break
				}
				if br.getAvailIn() > len(s.buffer) {
					result = decoder_ERROR_UNREACHABLE
					break
				}
				s.bufferLength = copy(s.buffer[:], br.in[br.nextIn:])
				used = len(input)
				break
			}
			if s.bufferLength != 0 {
				s.bufferLength = 0
			} else {
				br.unload()
				used = len(input) - br.getAvailIn()
			}
			break
		}
		switch s.state {
		case stUninited:
			if !br.warmup() {
				result = needInput
				break
			}
			result = s.decodeWindowBits()
			if result != success {
				break
			}
			s.state = stInitialize
		case stInitialize:
			s.maxBackwardDistance = (1 << s.windowBits) - windowGap
			trees := make([]huffmanCode, 3*(huffmanMaxSize258+huffmanMaxSize26))
			s.blockTypeTrees = trees[:3*huffmanMaxSize258]
			s.blockLenTrees = trees[3*huffmanMaxSize258:]
			s.state = stMetablockBegin
			fallthrough
		case stMetablockBegin:
			s.metablockBegin()
			s.state = stMetablockHeader
			fallthrough
		case stMetablockHeader:
			result = s.decodeMetaBlockLength()
			if result != success {
				break
			}
			if s.isMetadata || s.isUncompressed {
				if !br.jumpToByteBoundary() {
					result = decoder_ERROR_FORMAT_PADDING_1
					break
				}
			}
			if s.isMetadata {
				s.state = stMetadata
				break
			}
			if s.metaBlockRemainingLen == 0 {
				s.state = stMetablockDone
				break
			}
			s.calculateRingBufferSize()
			if s.isUncompressed {
				s.state = stUncompressed
				break
			}
			s.state = stBeforeCompressedMetablockHeader
			fallthrough
		case stBeforeCompressedMetablockHeader:
			h := &s.header
			s.loopCounter = 0
			h.subLoopCounter = 0
			h.substateHuffman = hfNone
			h.substateTreeGroup = treeGroupNone
			h.substateContextMap = cmNone

			s.state = stHuffmanCode0
			fallthrough
		case stHuffmanCode0:
			if s.loopCounter >= 3 {
				s.state = stMetablockHeader2
				break
			}
			result = s.decodeVarLenUint8(&s.numBlockTypes[s.loopCounter])
			if result != success {
				break
			}
			s.numBlockTypes[s.loopCounter]++
			if s.numBlockTypes[s.loopCounter] < 2 {
				s.loopCounter++
				break
			}
			s.state = stHuffmanCode1
			fallthrough
		case stHuffmanCode1:
			alphabetSize := s.numBlockTypes[s.loopCounter] + 2
			treeOffset := s.loopCounter * huffmanMaxSize258
			result = s.readHuffmanCode(alphabetSize, alphabetSize, s.blockTypeTrees[treeOffset:], nil)
			if result != success {
				break
			}
			s.state = stHuffmanCode2
			fallthrough
		case stHuffmanCode2:
			alphabetSize := numBlockLenSymbols
			treeOffset := s.loopCounter * huffmanMaxSize26
			result = s.readHuffmanCode(alphabetSize, alphabetSize, s.blockLenTrees[treeOffset:], nil)
			if result != success {
				break
			}
			s.state = stHuffmanCode3
			fallthrough
		case stHuffmanCode3:
			treeOffset := s.loopCounter * huffmanMaxSize26
			if !s.safeReadBlockLength(&s.blockLength[s.loopCounter], s.blockLenTrees[treeOffset:]) {
				result = needInput
				break
			}
			s.loopCounter++
			s.state = stHuffmanCode0
		case stUncompressed:
			result = s.copyUncompressedBlockToOutput(&out)
			if result != success {
				break
			}
			s.state = stMetablockDone
		case stMetadata:
			result = s.skipMetadataBlock()
			if result != success {
				break
			}
			s.state = stMetablockDone
		case stMetablockHeader2:
			bits, ok := br.safeReadBits(6)
			if !ok {
				result = needInput
				break
			}
			s.distancePostfixBits = bits & int(bitMask(2))
			bits >>= 2
			s.numDirectDistanceCodes = bits << s.distancePostfixBits
			s.contextModes = make([]byte, s.numBlockTypes[0])
			s.loopCounter = 0
			s.state = stContextModes
			fallthrough
		case stContextModes:
			result = s.readContextModes()
			if result != success {
				break
			}
			s.state = stContextMap1
			fallthrough
		case stContextMap1:
			result = s.decodeContextMap(s.numBlockTypes[0]<<literalContextBits, &s.numLiteralHtrees, &s.contextMap)
			if result != success {
				break
			}
			s.detectTrivialLiteralBlockTypes()
			s.state = stContextMap2
			fallthrough
		case stContextMap2:
			npostfix := s.distancePostfixBits
			ndirect := s.numDirectDistanceCodes
			distanceAlphabetSizeMax := distanceAlphabetSize(npostfix, ndirect, maxDistanceBits)
			distanceAlphabetSizeLimit := distanceAlphabetSizeMax
			result = s.decodeContextMap(s.numBlockTypes[2]<<distanceContextBits, &s.numDistHtrees, &s.distContextMap)
			if result != success {
				break
			}
			s.literalHgroup.init(numLiteralSymbols, numLiteralSymbols, s.numLiteralHtrees)
			s.insertCopyHgroup.init(numCommandSymbols, numCommandSymbols, s.numBlockTypes[1])
			s.distanceHgroup.init(distanceAlphabetSizeMax, distanceAlphabetSizeLimit, s.numDistHtrees)
			s.loopCounter = 0
			s.state = stTreeGroup
			fallthrough
		case stTreeGroup:
			var hgroup *huffmanTreeGroup
			switch s.loopCounter {
			case 0:
				hgroup = &s.literalHgroup
			case 1:
				hgroup = &s.insertCopyHgroup
			case 2:
				hgroup = &s.distanceHgroup
			default:
				return used, len(output) - len(out), s.saveErrorCode(decoder_ERROR_UNREACHABLE, used)
			}
			result = s.huffmanTreeGroupDecode(hgroup)

			if result != success {
				break
			}
			s.loopCounter++
			if s.loopCounter < 3 {
				break
			}
			s.state = stBeforeCompressedMetablockBody
			fallthrough
		case stBeforeCompressedMetablockBody:
			s.prepareLiteralDecoding()
			s.distContextMapSlice = s.distContextMap
			s.htreeCommand = s.insertCopyHgroup.htrees[0]
			s.ensureRingBuffer()
			s.calculateDistanceLUT()
			s.state = stCommandBegin
			fallthrough
		case stCommandBegin, stCommandInner, stCommandPostDecodeLiterals, stCommandPostWrapCopy:
			result = s.processCommands()
			if result == needInput {
				result = s.safeProcessCommands()
			}
		case stCommandInnerWrite, stCommandPostWrite1, stCommandPostWrite2:
			result = s.writeRingBuffer(&out, false)
			if result != success {
				break
			}
			s.wrapRingBuffer()
			if s.ringBufferSize == 1<<s.windowBits {
				s.maxDistance = s.maxBackwardDistance
			}
			if s.state == stCommandPostWrite1 {
				if s.metaBlockRemainingLen == 0 {
					s.state = stMetablockDone
				} else {
					s.state = stCommandBegin
				}
			} else if s.state == stCommandPostWrite2 {
				s.state = stCommandPostWrapCopy
			} else {
				if s.loopCounter == 0 {
					if s.metaBlockRemainingLen == 0 {
						s.state = stMetablockDone
					} else {
						s.state = stCommandPostDecodeLiterals
					}
					break
				}
				s.state = stCommandInner
			}
		case stMetablockDone:
			if s.metaBlockRemainingLen < 0 {
				result = decoder_ERROR_FORMAT_BLOCK_LENGTH_2
				break
			}
			s.cleanupAfterMetablock()
			if !s.isLastMetablock {
				s.state = stMetablockBegin
				break
			}
			if !br.jumpToByteBoundary() {
				result = decoder_ERROR_FORMAT_PADDING_2
				break
			}
			if s.bufferLength == 0 {
				br.unload()
				used = len(input) - br.getAvailIn()
			}
			s.state = stDone
			fallthrough
		case stDone:
			if s.ringBuffer != nil {
				result = s.writeRingBuffer(&out, true)
				if result != success {
					break
				}
			}
			return used, len(output) - len(out), s.saveErrorCode(result, used)
		default:
			result = decoder_ERROR_UNREACHABLE
		}
	}
	return used, len(output) - len(out), s.saveErrorCode(result, used)
}

func (s *Decoder) HasMoreOutput() bool {
	if s.errorCode < 0 {
		return false
	}
	return s.ringBuffer != nil && s.unwrittenBytes(false) != 0
}

func (s *Decoder) IsFinished() bool {
	return s.state == stDone && !s.HasMoreOutput()
}

func (s *Decoder) GetErrorCode() Code {
	return s.errorCode
}
