// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/bytestring/ber.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package bytestring

const maxDepth = 128

func isStringType(tag Tag) bool {
	// As upstream, constructed BIT STRING is deliberately excluded.
	switch tag &^ Constructed {
	case OctetString, UTF8String, NumericString, PrintableString, T61String,
		VideotexString, IA5String, GraphicString, VisibleString, GeneralString,
		UniversalString, BMPString:
		return true
	default:
		return false
	}
}

func (c CBS) findBER(berFound *bool, depth uint32) bool {
	if depth > maxDepth {
		return false
	}
	*berFound = false
	for c.Len() > 0 {
		var contents CBS
		var tag Tag
		var headerLen int
		var indefinite bool
		if !c.GetAnyBERASN1Element(&contents, &tag, &headerLen, berFound, &indefinite) {
			return false
		}
		if *berFound {
			return true
		}
		if tag&Constructed != 0 {
			if isStringType(tag) {
				*berFound = true
				return true
			}
			if !contents.Skip(headerLen) || !contents.findBER(berFound, depth+1) {
				return false
			}
			if *berFound {
				return true
			}
		}
	}
	return true
}

func (c *CBS) getEOC() bool {
	if c.Len() >= 2 && c.data[0] == 0 && c.data[1] == 0 {
		return c.Skip(2)
	}
	return false
}

func (c *CBS) convertBER(out *CBB, stringTag Tag, lookingForEOC bool, depth uint32) bool {
	if depth > maxDepth {
		return false
	}
	for c.Len() > 0 {
		if lookingForEOC && c.getEOC() {
			return true
		}
		var contents CBS
		var tag Tag
		childStringTag := stringTag
		var headerLen int
		var indefinite bool
		var outContentsStorage CBB
		var outContents *CBB
		if !c.GetAnyBERASN1Element(&contents, &tag, &headerLen, nil, &indefinite) {
			return false
		}
		if stringTag != 0 {
			if tag&^Constructed != stringTag {
				return false
			}
			outContents = out
		} else {
			outTag := tag
			if tag&Constructed != 0 && isStringType(tag) {
				outTag &^= Constructed
				childStringTag = outTag
			}
			if !out.AddASN1(&outContentsStorage, outTag) {
				return false
			}
			outContents = &outContentsStorage
		}
		if indefinite {
			if !c.convertBER(outContents, childStringTag, true, depth+1) || !out.Flush() {
				return false
			}
			continue
		}
		if !contents.Skip(headerLen) {
			return false
		}
		if tag&Constructed != 0 {
			if !contents.convertBER(outContents, childStringTag, false, depth+1) {
				return false
			}
		} else if !outContents.AddBytes(contents.Data()) {
			return false
		}
		if !out.Flush() {
			return false
		}
	}
	return !lookingForEOC
}

func (c *CBS) ASN1BERToDER(out *CBS, outStorage *[]byte) bool {
	var cbb CBB
	var conversionNeeded bool
	if !c.findBER(&conversionNeeded, 0) {
		return false
	}
	if !conversionNeeded {
		if !c.GetAnyASN1Element(out, nil, nil) {
			return false
		}
		*outStorage = nil
		return true
	}
	if !cbb.Init(c.Len()) ||
		!c.convertBER(&cbb, 0, false, 0) ||
		!cbb.Finish(outStorage) {
		cbb.Cleanup()
		return false
	}
	out.Init(*outStorage)
	return true
}

func (c *CBS) GetASN1ImplicitString(out *CBS, outStorage *[]byte, outer, inner Tag) bool {
	if c.PeekASN1Tag(outer) {
		*outStorage = nil
		return c.GetASN1(out, outer)
	}
	var result CBB
	var child CBS
	var data []byte
	if !result.Init(c.Len()) || !c.GetASN1(&child, outer|Constructed) {
		goto err
	}
	for child.Len() > 0 {
		var chunk CBS
		if !child.GetASN1(&chunk, inner) || !result.AddBytes(chunk.Data()) {
			goto err
		}
	}
	if !result.Finish(&data) {
		goto err
	}
	out.Init(data)
	*outStorage = data
	return true

err:
	result.Cleanup()
	return false
}
