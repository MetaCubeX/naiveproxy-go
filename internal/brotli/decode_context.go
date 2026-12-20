// Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/dec/decode.c in NaiveProxy v154.0.8037.49-5.

package brotli

import "encoding/binary"

func readBlockLength(table []huffmanCode, br *bitReader) int {
	code := readSymbol(table, br)
	nBits := prefixCodeRanges[code].bits
	return prefixCodeRanges[code].offset + br.readBits24(nBits)
}

func (s *Decoder) safeReadBlockLength(result *int, table []huffmanCode) bool {
	br := &s.br
	var index int
	if s.substateReadBlockLength == readBlockLengthNone {
		var ok bool
		index, ok = safeReadSymbol(table, br)
		if !ok {
			return false
		}
	} else {
		index = s.blockLengthIndex
	}
	nBits := prefixCodeRanges[index].bits
	offset := prefixCodeRanges[index].offset
	bits, ok := br.safeReadBits(nBits)
	if !ok {
		s.blockLengthIndex = index
		s.substateReadBlockLength = readBlockLengthSuffix
		return false
	}
	*result = offset + bits
	s.substateReadBlockLength = readBlockLengthNone
	return true
}

func (s *Decoder) inverseMoveToFrontTransform(v []byte) {
	i := 1
	upperBound := s.mtfUpperBound
	mtf := s.mtf[4:]
	// Keep mtf_u8[-1] in the final byte of the spare uint32.
	mtfU8 := s.mtf[3:]
	pattern := uint32(0x03020100)
	binary.LittleEndian.PutUint32(mtf, pattern)
	for {
		pattern += 0x04040404
		binary.LittleEndian.PutUint32(mtf[4*i:], pattern)
		i++
		if i > upperBound {
			break
		}
	}
	upperBound = 0
	for i = 0; i < len(v); i++ {
		index := int(v[i])
		value := mtfU8[index+1]
		upperBound |= int(v[i])
		v[i] = value
		mtfU8[0] = value
		for {
			mtfU8[index+1] = mtfU8[index]
			index--
			if index < 0 {
				break
			}
		}
	}
	s.mtfUpperBound = upperBound >> 2
}

func (s *Decoder) huffmanTreeGroupDecode(group *huffmanTreeGroup) Code {
	h := &s.header
	if h.substateTreeGroup != treeGroupLoop {
		h.next = 0
		h.htreeIndex = 0
		h.substateTreeGroup = treeGroupLoop
	}
	for h.htreeIndex < len(group.htrees) {
		var tableSize int
		next := group.codes[h.next:]
		result := s.readHuffmanCode(int(group.alphabetSizeMax), int(group.alphabetSizeLimit), next, &tableSize)
		if result != success {
			return result
		}
		group.htrees[h.htreeIndex] = next[:tableSize]
		h.next += tableSize
		h.htreeIndex++
	}
	h.substateTreeGroup = treeGroupNone
	return success
}

func (s *Decoder) decodeContextMap(contextMapSize int, numHtrees *int, contextMapArg *[]byte) Code {
	h, br := &s.header, &s.br
	switch h.substateContextMap {
	case cmNone:
		if r := s.decodeVarLenUint8(numHtrees); r != success {
			return r
		}
		*numHtrees++
		h.contextIndex = 0
		*contextMapArg = make([]byte, contextMapSize)
		if *numHtrees <= 1 {
			return success
		}
		h.substateContextMap = cmReadPrefix
		fallthrough
	case cmReadPrefix:
		bits, ok := br.safeGetBits(5)
		if !ok {
			return needInput
		}
		if bits&1 != 0 {
			h.maxRunLengthPrefix = (bits >> 1) + 1
			br.dropBits(5)
		} else {
			h.maxRunLengthPrefix = 0
			br.dropBits(1)
		}
		h.substateContextMap = cmHuffman
		fallthrough
	case cmHuffman:
		alphabetSize := *numHtrees + h.maxRunLengthPrefix
		if r := s.readHuffmanCode(alphabetSize, alphabetSize, h.contextMapTable[:], nil); r != success {
			return r
		}
		h.code = 0xffff
		h.substateContextMap = cmDecode
		fallthrough
	case cmDecode:
		contextIndex := h.contextIndex
		maxRunLengthPrefix := h.maxRunLengthPrefix
		contextMap := *contextMapArg
		code := h.code
		skipPreamble := code != 0xffff
		for contextIndex < contextMapSize || skipPreamble {
			if !skipPreamble {
				var ok bool
				code, ok = safeReadSymbol(h.contextMapTable[:], br)
				if !ok {
					h.code = 0xffff
					h.contextIndex = contextIndex
					return needInput
				}
				if code == 0 {
					contextMap[contextIndex] = 0
					contextIndex++
					continue
				}
				if code > maxRunLengthPrefix {
					contextMap[contextIndex] = byte(code - maxRunLengthPrefix)
					contextIndex++
					continue
				}
			} else {
				skipPreamble = false
			}
			reps, ok := br.safeReadBits(code)
			if !ok {
				h.code = code
				h.contextIndex = contextIndex
				return needInput
			}
			reps += 1 << code
			if contextIndex+reps > contextMapSize {
				return decoder_ERROR_FORMAT_CONTEXT_MAP_REPEAT
			}
			for reps > 0 {
				contextMap[contextIndex] = 0
				contextIndex++
				reps--
			}
		}
		fallthrough
	case cmTransform:
		bits, ok := br.safeReadBits(1)
		if !ok {
			h.substateContextMap = cmTransform
			return needInput
		}
		if bits != 0 {
			s.inverseMoveToFrontTransform(*contextMapArg)
		}
		h.substateContextMap = cmNone
		return success
	default:
		return decoder_ERROR_UNREACHABLE
	}
}

func (s *Decoder) decodeBlockTypeAndLength(safe bool, treeType int) Code {
	maxBlockType := s.numBlockTypes[treeType]
	if maxBlockType <= 1 {
		return decoder_ERROR_FORMAT_BLOCK_SWITCH
	}
	typeTree := s.blockTypeTrees[treeType*huffmanMaxSize258:]
	lenTree := s.blockLenTrees[treeType*huffmanMaxSize26:]
	ringBuffer := s.blockTypeRB[treeType*2:]
	br := &s.br
	var blockType int
	if !safe {
		blockType = readSymbol(typeTree, br)
		s.blockLength[treeType] = readBlockLength(lenTree, br)
	} else {
		memento := br.saveState()
		var ok bool
		blockType, ok = safeReadSymbol(typeTree, br)
		if !ok {
			return needInput
		}
		if !s.safeReadBlockLength(&s.blockLength[treeType], lenTree) {
			s.substateReadBlockLength = readBlockLengthNone
			br.restoreState(memento)
			return needInput
		}
	}
	if blockType == 1 {
		blockType = ringBuffer[1] + 1
	} else if blockType == 0 {
		blockType = ringBuffer[0]
	} else {
		blockType -= 2
	}
	if blockType >= maxBlockType {
		blockType -= maxBlockType
	}
	ringBuffer[0], ringBuffer[1] = ringBuffer[1], blockType
	return success
}

func (s *Decoder) detectTrivialLiteralBlockTypes() {
	s.trivialLiteralContexts = [8]uint32{}
	for i := 0; i < s.numBlockTypes[0]; i++ {
		off := i << literalContextBits
		var diff byte
		sample := s.contextMap[off]
		for j := 0; j < 1<<literalContextBits; j++ {
			diff |= s.contextMap[off+j] ^ sample
		}
		if diff == 0 {
			s.trivialLiteralContexts[i>>5] |= 1 << (i & 31)
		}
	}
}

func (s *Decoder) prepareLiteralDecoding() {
	blockType := s.blockTypeRB[1]
	contextOffset := blockType << literalContextBits
	s.contextMapSlice = s.contextMap[contextOffset:]
	trivial := s.trivialLiteralContexts[blockType>>5]
	s.trivialLiteralContext = (trivial>>(blockType&31))&1 != 0
	s.literalHtree = s.literalHgroup.htrees[s.contextMapSlice[0]]
	contextMode := int(s.contextModes[blockType] & 3)
	s.contextLookup = contextLookup[contextMode*512:]
}

func (s *Decoder) decodeLiteralBlockSwitchInternal(safe bool) Code {
	if r := s.decodeBlockTypeAndLength(safe, 0); r != success {
		return r
	}
	s.prepareLiteralDecoding()
	return success
}

func (s *Decoder) decodeCommandBlockSwitchInternal(safe bool) Code {
	if r := s.decodeBlockTypeAndLength(safe, 1); r != success {
		return r
	}
	s.htreeCommand = s.insertCopyHgroup.htrees[s.blockTypeRB[3]]
	return success
}

func (s *Decoder) decodeDistanceBlockSwitchInternal(safe bool) Code {
	if r := s.decodeBlockTypeAndLength(safe, 2); r != success {
		return r
	}
	s.distContextMapSlice = s.distContextMap[s.blockTypeRB[5]<<distanceContextBits:]
	s.distHtreeIndex = s.distContextMapSlice[s.distanceContext]
	return success
}

func (s *Decoder) readContextModes() Code {
	br := &s.br
	i := s.loopCounter
	for i < s.numBlockTypes[0] {
		bits, ok := br.safeReadBits(2)
		if !ok {
			s.loopCounter = i
			return needInput
		}
		s.contextModes[i] = byte(bits)
		i++
	}
	return success
}
