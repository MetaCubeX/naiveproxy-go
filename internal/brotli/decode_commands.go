// Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/dec/decode.c in NaiveProxy v154.0.8037.49-5.

package brotli

func (s *Decoder) takeDistanceFromRingBuffer() {
	offset := s.distanceCode - 3
	if s.distanceCode <= 3 {
		s.distanceContext = 1 >> s.distanceCode
		s.distanceCode = s.distRB[(s.distRBIdx-offset)&3]
		s.distRBIdx -= s.distanceContext
	} else {
		indexDelta, base := 3, s.distanceCode-10
		if s.distanceCode < 10 {
			base = s.distanceCode - 4
		} else {
			indexDelta = 2
		}
		delta := ((0x605142 >> (4 * base)) & 15) - 3
		s.distanceCode = s.distRB[(s.distRBIdx+indexDelta)&3] + delta
		if s.distanceCode <= 0 {
			s.distanceCode = 0x7fffffff
		}
	}
}

func safeReadBits(br *bitReader, nBits int) (int, bool) {
	if nBits != 0 {
		return br.safeReadBits(nBits)
	}
	return 0, true
}

func safeReadBits32(br *bitReader, nBits int) (int, bool) {
	if nBits != 0 {
		return br.safeReadBits32(nBits)
	}
	return 0, true
}

func (s *Decoder) calculateDistanceLUT() {
	b := &s.body
	npostfix, ndirect := s.distancePostfixBits, s.numDirectDistanceCodes
	alphabetSizeLimit := int(s.distanceHgroup.alphabetSizeLimit)
	postfix := 1 << npostfix
	bits, half, i := 1, 0, numDistanceShortCodes
	for j := 0; j < ndirect; j++ {
		b.distExtraBits[i] = 0
		b.distOffset[i] = j + 1
		i++
	}
	for i < alphabetSizeLimit {
		base := ndirect + ((((2 + half) << bits) - 4) << npostfix) + 1
		for j := 0; j < postfix; j++ {
			b.distExtraBits[i] = byte(bits)
			b.distOffset[i] = base + j
			i++
		}
		bits += half
		half ^= 1
	}
}

func (s *Decoder) readDistanceInternal(safe bool) bool {
	br := &s.br
	b := &s.body
	var code, bits int
	var memento bitReaderState
	distanceTree := s.distanceHgroup.htrees[s.distHtreeIndex]
	if !safe {
		code = readSymbol(distanceTree, br)
	} else {
		memento = br.saveState()
		var ok bool
		code, ok = safeReadSymbol(distanceTree, br)
		if !ok {
			return false
		}
	}
	s.blockLength[2]--
	s.distanceContext = 0
	if code&^0xf == 0 {
		s.distanceCode = code
		s.takeDistanceFromRingBuffer()
		return true
	}
	n := int(b.distExtraBits[code])
	if !safe {
		bits = br.readBits32(n)
	} else {
		var ok bool
		bits, ok = safeReadBits32(br, n)
		if !ok {
			s.blockLength[2]++
			br.restoreState(memento)
			return false
		}
	}
	s.distanceCode = b.distOffset[code] + (bits << s.distancePostfixBits)
	return true
}

func (s *Decoder) readCommandInternal(safe bool, insertLength *int) bool {
	br := &s.br
	var cmdCode, insertLenExtra, copyLength int
	var memento bitReaderState
	if !safe {
		cmdCode = readSymbol(s.htreeCommand, br)
	} else {
		memento = br.saveState()
		var ok bool
		cmdCode, ok = safeReadSymbol(s.htreeCommand, br)
		if !ok {
			return false
		}
	}
	v := cmdLUT[cmdCode]
	s.distanceCode = int(v.distanceCode)
	s.distanceContext = int(v.context)
	s.distHtreeIndex = s.distContextMapSlice[s.distanceContext]
	*insertLength = int(v.insertLenOffset)
	if !safe {
		if v.insertLenExtraBits != 0 {
			insertLenExtra = br.readBits24(int(v.insertLenExtraBits))
		}
		copyLength = br.readBits24(int(v.copyLenExtraBits))
	} else {
		var ok bool
		insertLenExtra, ok = safeReadBits(br, int(v.insertLenExtraBits))
		if ok {
			copyLength, ok = safeReadBits(br, int(v.copyLenExtraBits))
		}
		if !ok {
			br.restoreState(memento)
			return false
		}
	}
	s.copyLength = copyLength + int(v.copyLenOffset)
	s.blockLength[1]--
	*insertLength += insertLenExtra
	return true
}

func checkInputAmount(safe bool, br *bitReader) bool {
	if safe {
		return true
	}
	return br.checkInputAmount()
}

// processCommandsInternal is called first with the fast bit reader and then
// with the resumable reader when fewer than BROTLI_FAST_INPUT_SLACK bytes remain.
func (s *Decoder) processCommandsInternal(safe bool) Code {
	pos, i := s.pos, s.loopCounter
	result := success
	br := &s.br
	if !checkInputAmount(safe, br) {
		result = needInput
		goto saveStateAndReturn
	}
	if !safe {
		br.warmup()
	}
	switch s.state {
	case stCommandBegin:
		goto commandBegin
	case stCommandInner:
		goto commandInner
	case stCommandPostDecodeLiterals:
		goto commandPostDecodeLiterals
	case stCommandPostWrapCopy:
		goto commandPostWrapCopy
	default:
		return decoder_ERROR_UNREACHABLE
	}
commandBegin:
	if safe {
		s.state = stCommandBegin
	}
	if !checkInputAmount(safe, br) {
		s.state = stCommandBegin
		result = needInput
		goto saveStateAndReturn
	}
	if s.blockLength[1] == 0 {
		result = s.decodeCommandBlockSwitchInternal(safe)
		if result != success {
			goto saveStateAndReturn
		}
		goto commandBegin
	}
	if !s.readCommandInternal(safe, &i) {
		result = needInput
		goto saveStateAndReturn
	}
	if i == 0 {
		goto commandPostDecodeLiterals
	}
	s.metaBlockRemainingLen -= i
commandInner:
	if safe {
		s.state = stCommandInner
	}
	if s.trivialLiteralContext {
		pre := preloadSymbol(safe, s.literalHtree, br)
		if !safe {
			numSteps := i - 1
			if numSteps > 0 && numSteps > s.blockLength[0] {
				numSteps = s.blockLength[0]
			}
			if s.ringBufferSize >= pos && s.ringBufferSize-pos <= numSteps {
				numSteps = s.ringBufferSize - pos - 1
			}
			if numSteps < 0 {
				numSteps = 0
			}
			numSteps = copyPreloadedSymbolsToU8(s.literalHtree, br, &pre, s.ringBuffer, pos, numSteps)
			pos += numSteps
			s.blockLength[0] -= numSteps
			i -= numSteps
			for i != 0 {
				if !checkInputAmount(safe, br) {
					s.state = stCommandInner
					result = needInput
					goto saveStateAndReturn
				}
				if s.blockLength[0] == 0 {
					goto nextLiteralBlock
				}
				copyPreloadedSymbolsToU8(s.literalHtree, br, &pre, s.ringBuffer, pos, 1)
				s.blockLength[0]--
				pos++
				i--
				if pos == s.ringBufferSize {
					s.state = stCommandInnerWrite
					goto saveStateAndReturn
				}
			}
		} else {
			for i != 0 {
				if s.blockLength[0] == 0 {
					goto nextLiteralBlock
				}
				literal, ok := safeReadSymbol(s.literalHtree, br)
				if !ok {
					result = needInput
					goto saveStateAndReturn
				}
				s.ringBuffer[pos] = byte(literal)
				s.blockLength[0]--
				pos++
				i--
				if pos == s.ringBufferSize {
					s.state = stCommandInnerWrite
					goto saveStateAndReturn
				}
			}
		}
	} else {
		p1, p2 := s.ringBuffer[(pos-1)&s.ringBufferMask], s.ringBuffer[(pos-2)&s.ringBufferMask]
		for i != 0 {
			if !checkInputAmount(safe, br) {
				s.state = stCommandInner
				result = needInput
				goto saveStateAndReturn
			}
			if s.blockLength[0] == 0 {
				goto nextLiteralBlock
			}
			context := s.contextLookup[p1] | s.contextLookup[256+int(p2)]
			hc := s.literalHgroup.htrees[s.contextMapSlice[context]]
			p2 = p1
			if !safe {
				p1 = byte(readSymbol(hc, br))
			} else {
				literal, ok := safeReadSymbol(hc, br)
				if !ok {
					result = needInput
					goto saveStateAndReturn
				}
				p1 = byte(literal)
			}
			s.ringBuffer[pos] = p1
			s.blockLength[0]--
			pos++
			i--
			if pos == s.ringBufferSize {
				s.state = stCommandInnerWrite
				goto saveStateAndReturn
			}
		}
	}
	if s.metaBlockRemainingLen <= 0 {
		s.state = stMetablockDone
		goto saveStateAndReturn
	}
commandPostDecodeLiterals:
	if safe {
		s.state = stCommandPostDecodeLiterals
	}
	if s.distanceCode >= 0 {
		s.distanceContext = 0
		if s.distanceCode == 0 {
			s.distanceContext = 1
		}
		s.distRBIdx--
		s.distanceCode = s.distRB[s.distRBIdx&3]
	} else {
		if s.blockLength[2] == 0 {
			result = s.decodeDistanceBlockSwitchInternal(safe)
			if result != success {
				goto saveStateAndReturn
			}
		}
		if !s.readDistanceInternal(safe) {
			result = needInput
			goto saveStateAndReturn
		}
	}
	if s.maxDistance != s.maxBackwardDistance {
		s.maxDistance = pos
		if pos >= s.maxBackwardDistance {
			s.maxDistance = s.maxBackwardDistance
		}
	}
	i = s.copyLength
	if s.distanceCode > s.maxDistance {
		if s.distanceCode > maxAllowedDistance {
			return decoder_ERROR_FORMAT_DISTANCE
		}
		// No user-attached compound or context-specific dictionaries in Chromium.
		// The client only installs the built-in dictionary. Its 25..31
		// entries have zero size bits and fail the same check as in decode.c.
		if i >= sharedMinDictionaryWordLength && i <= sharedMaxDictionaryWordLength {
			words := &kBrotliDictionary
			transforms := &kBrotliTransforms
			offset := int(words.offsetsByLength[i])
			shift := int(words.sizeBitsByLength[i])
			address := s.distanceCode - s.maxDistance - 1
			mask := int(bitMask(shift))
			wordIdx := address & mask
			transformIdx := address >> shift
			s.distRBIdx += s.distanceContext
			offset += wordIdx * i
			if words.sizeBitsByLength[i] == 0 {
				return decoder_ERROR_FORMAT_DICTIONARY
			}
			if words.data == nil {
				return decoder_ERROR_DICTIONARY_NOT_SET
			}
			if transformIdx < transforms.numTransforms {
				word := words.data[offset : offset+i]
				length := i
				if transformIdx == int(transforms.cutOffTransforms[0]) {
					copy(s.ringBuffer[pos:], word)
				} else {
					length = transformDictionaryWord(s.ringBuffer[pos:], word, length, transforms, transformIdx)
					if length == 0 && s.distanceCode <= 120 {
						return decoder_ERROR_FORMAT_TRANSFORM
					}
				}
				pos += length
				s.metaBlockRemainingLen -= length
				if pos >= s.ringBufferSize {
					s.state = stCommandPostWrite1
					goto saveStateAndReturn
				}
			} else {
				return decoder_ERROR_FORMAT_TRANSFORM
			}
		} else {
			return decoder_ERROR_FORMAT_DICTIONARY
		}
	} else {
		srcStart := (pos - s.distanceCode) & s.ringBufferMask
		copyDst := s.ringBuffer[pos:]
		copySrc := s.ringBuffer[srcStart:]
		dstEnd := pos + i
		srcEnd := srcStart + i
		s.distRB[s.distRBIdx&3] = s.distanceCode
		s.distRBIdx++
		s.metaBlockRemainingLen -= i
		copy(copyDst[:16], copySrc[:16])
		if srcEnd > pos && dstEnd > srcStart {
			goto commandPostWrapCopy
		}
		if dstEnd >= s.ringBufferSize || srcEnd >= s.ringBufferSize {
			goto commandPostWrapCopy
		}
		pos += i
		if i > 16 {
			if i > 32 {
				copy(copyDst[16:i], copySrc[16:i])
			} else {
				copy(copyDst[16:32], copySrc[16:32])
			}
		}
	}
	if s.metaBlockRemainingLen <= 0 {
		s.state = stMetablockDone
		goto saveStateAndReturn
	}
	goto commandBegin
commandPostWrapCopy:
	{
		wrapGuard := s.ringBufferSize - pos
		for i--; i >= 0; i-- {
			s.ringBuffer[pos] = s.ringBuffer[(pos-s.distanceCode)&s.ringBufferMask]
			pos++
			wrapGuard--
			if wrapGuard == 0 {
				s.state = stCommandPostWrite2
				goto saveStateAndReturn
			}
		}
	}
	if s.metaBlockRemainingLen <= 0 {
		s.state = stMetablockDone
		goto saveStateAndReturn
	}
	goto commandBegin
nextLiteralBlock:
	result = s.decodeLiteralBlockSwitchInternal(safe)
	if result != success {
		goto saveStateAndReturn
	}
	goto commandInner
saveStateAndReturn:
	s.pos = pos
	s.loopCounter = i
	return result
}

func (s *Decoder) processCommands() Code {
	return s.processCommandsInternal(false)
}

func (s *Decoder) safeProcessCommands() Code {
	return s.processCommandsInternal(true)
}
