// Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/dec/decode.c in NaiveProxy v154.0.8037.49-5.

package brotli

func (s *Decoder) readSimpleHuffmanSymbols(alphabetSizeMax, alphabetSizeLimit int) Code {
	br, h := &s.br, &s.header
	maxBits := log2Floor(alphabetSizeMax - 1)
	i, numSymbols := h.subLoopCounter, h.symbol
	for i <= numSymbols {
		v, ok := br.safeReadBits(maxBits)
		if !ok {
			h.subLoopCounter = i
			h.substateHuffman = hfSimpleRead
			return needInput
		}
		if v >= alphabetSizeLimit {
			return decoder_ERROR_FORMAT_SIMPLE_HUFFMAN_ALPHABET
		}
		h.symbolLists[i] = uint16(v)
		i++
	}
	for i = 0; i < numSymbols; i++ {
		for k := i + 1; k <= numSymbols; k++ {
			if h.symbolLists[i] == h.symbolLists[k] {
				return decoder_ERROR_FORMAT_SIMPLE_HUFFMAN_SAME
			}
		}
	}
	return success
}

func (h *metablockHeaderArena) processSingleCodeLength(r *codeLengthState, codeLen int) {
	r.repeat = 0
	if codeLen != 0 {
		h.symbolLists[h.nextSymbol[codeLen]+symbolListsOffset] = uint16(r.symbol)
		h.nextSymbol[codeLen] = r.symbol
		r.prevCodeLen = codeLen
		r.space -= 32768 >> codeLen
		h.codeLengthHisto[codeLen]++
	}
	r.symbol++
}

func (h *metablockHeaderArena) processRepeatedCodeLength(r *codeLengthState, codeLen, repeatDelta, alphabetSize int) {
	extraBits, newLen := 3, 0
	if codeLen == repeatPreviousCodeLength {
		newLen = r.prevCodeLen
		extraBits = 2
	}
	if r.repeatCodeLen != newLen {
		r.repeat = 0
		r.repeatCodeLen = newLen
	}
	oldRepeat := r.repeat
	if r.repeat > 0 {
		r.repeat -= 2
		r.repeat <<= extraBits
	}
	r.repeat += repeatDelta + 3
	repeatDelta = r.repeat - oldRepeat
	if r.symbol+repeatDelta > alphabetSize {
		r.symbol = alphabetSize
		r.space = 0xfffff
		return
	}
	if r.repeatCodeLen != 0 {
		last := r.symbol + repeatDelta
		next := h.nextSymbol[r.repeatCodeLen]
		for r.symbol < last {
			h.symbolLists[next+symbolListsOffset] = uint16(r.symbol)
			next = r.symbol
			r.symbol++
		}
		h.nextSymbol[r.repeatCodeLen] = next
		r.space -= uint64(repeatDelta) << (15 - r.repeatCodeLen)
		h.codeLengthHisto[r.repeatCodeLen] += uint16(repeatDelta)
	} else {
		r.symbol += repeatDelta
	}
}

func (s *Decoder) readSymbolCodeLengths(alphabetSize int) Code {
	br, h := &s.br, &s.header
	r := h.codeLengthState
	if !br.warmup() {
		return needInput
	}
	for r.symbol < alphabetSize && r.space > 0 {
		if !br.checkInputAmount() {
			h.codeLengthState = r
			return needInput
		}
		br.fillBitWindow16()
		p := h.table[br.getBitsUnmasked()&bitMask(huffmanMaxCodeLengthCodeLength)]
		br.dropBits(int(p.bits))
		codeLen := int(p.value)
		if codeLen < repeatPreviousCodeLength {
			h.processSingleCodeLength(&r, codeLen)
		} else {
			extraBits := 3
			if codeLen == repeatPreviousCodeLength {
				extraBits = 2
			}
			repeatDelta := br.getBitsUnmasked() & bitMask(extraBits)
			br.dropBits(extraBits)
			h.processRepeatedCodeLength(&r, codeLen, int(repeatDelta), alphabetSize)
		}
	}
	h.space = r.space
	return success
}

func (s *Decoder) safeReadSymbolCodeLengths(alphabetSize int) Code {
	br, h := &s.br, &s.header
	getByte := false
	for h.symbol < alphabetSize && h.space > 0 {
		if getByte && !br.pullByte() {
			return needInput
		}
		getByte = false
		availableBits := br.getAvailableBits()
		bits := uint64(0)
		if availableBits != 0 {
			bits = br.getBitsUnmasked()
		}
		p := h.table[bits&bitMask(huffmanMaxCodeLengthCodeLength)]
		if int(p.bits) > availableBits {
			getByte = true
			continue
		}
		codeLen := int(p.value)
		if codeLen < repeatPreviousCodeLength {
			br.dropBits(int(p.bits))
			h.processSingleCodeLength(&h.codeLengthState, codeLen)
		} else {
			extraBits := codeLen - 14
			repeatDelta := (bits >> p.bits) & bitMask(extraBits)
			if availableBits < int(p.bits)+extraBits {
				getByte = true
				continue
			}
			br.dropBits(int(p.bits) + extraBits)
			h.processRepeatedCodeLength(&h.codeLengthState, codeLen, int(repeatDelta), alphabetSize)
		}
	}
	return success
}

func (s *Decoder) readCodeLengthCodeLengths() Code {
	br, h := &s.br, &s.header
	numCodes, space := h.repeat, h.space
	i := h.subLoopCounter
	for ; i < codeLengthCodes; i++ {
		codeLenIdx := kCodeLengthCodeOrder[i]
		ix, ok := br.safeGetBits(4)
		if !ok {
			availableBits := br.getAvailableBits()
			if availableBits != 0 {
				ix = int(br.getBitsUnmasked() & 15)
			} else {
				ix = 0
			}
			if int(kCodeLengthPrefixLength[ix]) > availableBits {
				h.subLoopCounter = i
				h.repeat = numCodes
				h.space = space
				h.substateHuffman = hfComplex
				return needInput
			}
		}
		v := kCodeLengthPrefixValue[ix]
		br.dropBits(int(kCodeLengthPrefixLength[ix]))
		h.codeLengthCodeLengths[codeLenIdx] = v
		if v != 0 {
			space -= 32 >> v
			numCodes++
			h.codeLengthHisto[v]++
			if space-1 >= 32 {
				break
			}
		}
	}
	if numCodes != 1 && space != 0 {
		return decoder_ERROR_FORMAT_CL_SPACE
	}
	return success
}

func (s *Decoder) readHuffmanCode(alphabetSizeMax, alphabetSizeLimit int, table []huffmanCode, optTableSize *int) Code {
	br, h := &s.br, &s.header
	for {
		switch h.substateHuffman {
		case hfNone:
			n, ok := br.safeReadBits(2)
			if !ok {
				return needInput
			}
			h.subLoopCounter = n
			if n != 1 {
				h.space = 32
				h.repeat = 0
				for i := 0; i <= huffmanMaxCodeLengthCodeLength; i++ {
					h.codeLengthHisto[i] = 0
				}
				h.codeLengthCodeLengths = [codeLengthCodes]byte{}
				h.substateHuffman = hfComplex
				continue
			}
			fallthrough
		case hfSimpleSize:
			n, ok := br.safeReadBits(2)
			if !ok {
				h.substateHuffman = hfSimpleSize
				return needInput
			}
			h.symbol = n
			h.subLoopCounter = 0
			fallthrough
		case hfSimpleRead:
			if r := s.readSimpleHuffmanSymbols(alphabetSizeMax, alphabetSizeLimit); r != success {
				return r
			}
			fallthrough
		case hfSimpleBuild:
			if h.symbol == 3 {
				n, ok := br.safeReadBits(1)
				if !ok {
					h.substateHuffman = hfSimpleBuild
					return needInput
				}
				h.symbol += n
			}
			tableSize := buildSimpleHuffmanTable(table, huffmanTableBits, h.symbolLists[:], h.symbol)
			if optTableSize != nil {
				*optTableSize = tableSize
			}
			h.substateHuffman = hfNone
			return success
		case hfComplex:
			if r := s.readCodeLengthCodeLengths(); r != success {
				return r
			}
			buildCodeLengthsHuffmanTable(h.table[:], &h.codeLengthCodeLengths, &h.codeLengthHisto)
			h.codeLengthHisto = [16]uint16{}
			for i := 0; i <= huffmanMaxCodeLength; i++ {
				h.nextSymbol[i] = i - symbolListsOffset
				h.symbolLists[i] = 0xffff
			}
			h.symbol = 0
			h.prevCodeLen = initialRepeatedCodeLength
			h.repeat = 0
			h.repeatCodeLen = 0
			h.space = 32768
			h.substateHuffman = hfLengthSymbols
			fallthrough
		case hfLengthSymbols:
			r := s.readSymbolCodeLengths(alphabetSizeLimit)
			if r == needInput {
				r = s.safeReadSymbolCodeLengths(alphabetSizeLimit)
			}
			if r != success {
				return r
			}
			if h.space != 0 {
				return decoder_ERROR_FORMAT_HUFFMAN_SPACE
			}
			tableSize := buildHuffmanTable(table, huffmanTableBits, h.symbolLists[:], &h.codeLengthHisto)
			if optTableSize != nil {
				*optTableSize = tableSize
			}
			h.substateHuffman = hfNone
			return success
		default:
			return decoder_ERROR_UNREACHABLE
		}
	}
}
