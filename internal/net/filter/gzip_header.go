// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/filter/gzip_header.cc in NaiveProxy v154.0.8037.49-5.

package filter

import "bytes"

var gzipHeaderBytes = [...]byte{0x1f, 0x8b}

type headerStatus int

const (
	incompleteHeader headerStatus = iota
	completeHeader
	invalidHeader
)

const (
	flagFHCRC    = 2
	flagFExtra   = 4
	flagFName    = 8
	flagFComment = 16
)

const (
	inHeaderID1 = iota
	inHeaderID2
	inHeaderCM
	inHeaderFLG
	inHeaderMTimeByte0
	inHeaderMTimeByte1
	inHeaderMTimeByte2
	inHeaderMTimeByte3
	inHeaderXFL
	inHeaderOS
	inXLenByte0
	inXLenByte1
	inFExtra
	inFName
	inFComment
	inFHCRCByte0
	inFHCRCByte1
	inDone
)

type gzipHeader struct {
	state       int
	flags       byte
	extraLength uint16
}

func (h *gzipHeader) reset() {
	h.state = inHeaderID1
	h.flags = 0
	h.extraLength = 0
}

func (h *gzipHeader) readMore(inbuf []byte) (headerStatus, int) {
	pos := 0
	for pos < len(inbuf) {
		switch h.state {
		case inHeaderID1:
			if inbuf[pos] != gzipHeaderBytes[0] {
				return invalidHeader, 0
			}
			pos++
			h.state++
		case inHeaderID2:
			if inbuf[pos] != gzipHeaderBytes[1] {
				return invalidHeader, 0
			}
			pos++
			h.state++
		case inHeaderCM:
			if inbuf[pos] != 8 {
				return invalidHeader, 0
			}
			pos++
			h.state++
		case inHeaderFLG:
			h.flags = inbuf[pos] & (flagFHCRC | flagFExtra | flagFName | flagFComment)
			pos++
			h.state++
		case inHeaderMTimeByte0:
			pos++
			h.state++
		case inHeaderMTimeByte1:
			pos++
			h.state++
		case inHeaderMTimeByte2:
			pos++
			h.state++
		case inHeaderMTimeByte3:
			pos++
			h.state++
		case inHeaderXFL:
			pos++
			h.state++
		case inHeaderOS:
			pos++
			h.state++
		case inXLenByte0:
			if h.flags&flagFExtra == 0 {
				h.state = inFName
				break
			}
			h.extraLength = uint16(inbuf[pos])
			pos++
			h.state++
		case inXLenByte1:
			h.extraLength += uint16(inbuf[pos]) << 8
			pos++
			h.state++
			fallthrough
		case inFExtra:
			numExtraBytes := int(h.extraLength)
			if numExtraBytes > len(inbuf)-pos {
				numExtraBytes = len(inbuf) - pos
			}
			pos += numExtraBytes
			h.extraLength -= uint16(numExtraBytes)
			if h.extraLength == 0 {
				h.state = inFName
				h.flags &^= flagFExtra
			}
		case inFName:
			if h.flags&flagFName == 0 {
				h.state = inFComment
				break
			}
			n := bytes.IndexByte(inbuf[pos:], 0)
			if n < 0 {
				pos = len(inbuf)
				break
			}
			pos += n + 1
			h.flags &^= flagFName
			h.state = inFComment
		case inFComment:
			if h.flags&flagFComment == 0 {
				h.state = inFHCRCByte0
				break
			}
			n := bytes.IndexByte(inbuf[pos:], 0)
			if n < 0 {
				pos = len(inbuf)
				break
			}
			pos += n + 1
			h.flags &^= flagFComment
			h.state = inFHCRCByte0
		case inFHCRCByte0:
			if h.flags&flagFHCRC == 0 {
				h.state = inDone
				break
			}
			pos++
			h.state++
		case inFHCRCByte1:
			pos++
			h.flags &^= flagFHCRC
			h.state++
		case inDone:
			return completeHeader, pos
		}
	}
	if h.state > inHeaderOS && h.flags == 0 {
		return completeHeader, pos
	}
	return incompleteHeader, 0
}
