// Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/dec/decode.c in NaiveProxy v154.0.8037.49-5.

package brotli

func (s *Decoder) decodeWindowBits() Code {
	br := &s.br
	n := br.takeBits(1)
	if n == 0 {
		s.windowBits = 16
		return success
	}
	n = br.takeBits(3)
	if n != 0 {
		s.windowBits = (17 + n) & 63
		return success
	}
	n = br.takeBits(3)
	if n == 1 {
		// The client does not enable the large-window extension.
		return decoder_ERROR_FORMAT_WINDOW_BITS
	}
	if n != 0 {
		s.windowBits = (8 + n) & 63
		return success
	}
	s.windowBits = 17
	return success
}

func (s *Decoder) decodeVarLenUint8(value *int) Code {
	br := &s.br
	switch s.substateDecodeUint8 {
	case decodeUint8None:
		bits, ok := br.safeReadBits(1)
		if !ok {
			return needInput
		}
		if bits == 0 {
			*value = 0
			return success
		}
		fallthrough
	case decodeUint8Short:
		bits, ok := br.safeReadBits(3)
		if !ok {
			s.substateDecodeUint8 = decodeUint8Short
			return needInput
		}
		if bits == 0 {
			*value = 1
			s.substateDecodeUint8 = decodeUint8None
			return success
		}
		*value = bits
		fallthrough
	case decodeUint8Long:
		bits, ok := br.safeReadBits(*value)
		if !ok {
			s.substateDecodeUint8 = decodeUint8Long
			return needInput
		}
		*value = 1<<*value + bits
		s.substateDecodeUint8 = decodeUint8None
		return success
	default:
		return decoder_ERROR_UNREACHABLE
	}
}

func (s *Decoder) decodeMetaBlockLength() Code {
	br := &s.br
	for {
		switch s.substateMetablockHeader {
		case metaNone:
			bits, ok := br.safeReadBits(1)
			if !ok {
				return needInput
			}
			s.isLastMetablock = bits != 0
			s.metaBlockRemainingLen = 0
			s.isUncompressed = false
			s.isMetadata = false
			if !s.isLastMetablock {
				s.substateMetablockHeader = metaNibbles
				continue
			}
			s.substateMetablockHeader = metaEmpty
			fallthrough
		case metaEmpty:
			bits, ok := br.safeReadBits(1)
			if !ok {
				return needInput
			}
			if bits != 0 {
				s.substateMetablockHeader = metaNone
				return success
			}
			s.substateMetablockHeader = metaNibbles
			fallthrough
		case metaNibbles:
			bits, ok := br.safeReadBits(2)
			if !ok {
				return needInput
			}
			s.sizeNibbles = bits + 4
			s.loopCounter = 0
			if bits == 3 {
				s.isMetadata = true
				s.substateMetablockHeader = metaReserved
				continue
			}
			s.substateMetablockHeader = metaSize
			fallthrough
		case metaSize:
			for i := s.loopCounter; i < s.sizeNibbles; i++ {
				bits, ok := br.safeReadBits(4)
				if !ok {
					s.loopCounter = i
					return needInput
				}
				if i+1 == s.sizeNibbles && s.sizeNibbles > 4 && bits == 0 {
					return decoder_ERROR_FORMAT_EXUBERANT_NIBBLE
				}
				s.metaBlockRemainingLen |= bits << (i * 4)
			}
			s.substateMetablockHeader = metaUncompressed
			fallthrough
		case metaUncompressed:
			if !s.isLastMetablock {
				bits, ok := br.safeReadBits(1)
				if !ok {
					return needInput
				}
				s.isUncompressed = bits != 0
			}
			s.metaBlockRemainingLen++
			s.substateMetablockHeader = metaNone
			return success
		case metaReserved:
			bits, ok := br.safeReadBits(1)
			if !ok {
				return needInput
			}
			if bits != 0 {
				return decoder_ERROR_FORMAT_RESERVED
			}
			s.substateMetablockHeader = metaBytes
			fallthrough
		case metaBytes:
			bits, ok := br.safeReadBits(2)
			if !ok {
				return needInput
			}
			if bits == 0 {
				s.substateMetablockHeader = metaNone
				return success
			}
			s.sizeNibbles = bits
			s.substateMetablockHeader = metaMetadata
			fallthrough
		case metaMetadata:
			for i := s.loopCounter; i < s.sizeNibbles; i++ {
				bits, ok := br.safeReadBits(8)
				if !ok {
					s.loopCounter = i
					return needInput
				}
				if i+1 == s.sizeNibbles && s.sizeNibbles > 1 && bits == 0 {
					return decoder_ERROR_FORMAT_EXUBERANT_META_NIBBLE
				}
				s.metaBlockRemainingLen |= bits << (i * 8)
			}
			s.metaBlockRemainingLen++
			s.substateMetablockHeader = metaNone
			return success
		default:
			return decoder_ERROR_UNREACHABLE
		}
	}
}
