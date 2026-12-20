// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_request_headers.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/httputil"
)

type Header struct{ Name, Value string }

type requestHeadersIterator struct {
	started   bool
	headers   RequestHeaders
	curr, end int
}

func newRequestHeadersIterator(headers RequestHeaders) requestHeadersIterator {
	return requestHeadersIterator{headers: headers, end: len(headers)}
}

func (it *requestHeadersIterator) getNext() bool {
	if !it.started {
		it.started = true
		return it.curr != it.end
	}
	if it.curr == it.end {
		return false
	}
	it.curr++
	return it.curr != it.end
}

func (it *requestHeadersIterator) name() string  { return it.headers[it.curr].Name }
func (it *requestHeadersIterator) value() string { return it.headers[it.curr].Value }

// RequestHeaders uses the HttpRequestHeaders vector. Overwriting a value
// retains the position and spelling of the first occurrence.
type RequestHeaders []Header

func (h RequestHeaders) HasHeader(key string) bool { return h.findHeader(key) != len(h) }

func (h RequestHeaders) getHeaderView(key string) (string, bool) {
	it := h.findHeader(key)
	if it == len(h) {
		return "", false
	}
	return h[it].Value, true
}

func (h RequestHeaders) GetHeader(key string) (string, bool) {
	it := h.findHeader(key)
	if it == len(h) {
		return "", false
	}
	return h[it].Value, true
}

func (h *RequestHeaders) Clear() {
	for i := range *h {
		(*h)[i] = Header{}
	}
	*h = (*h)[:0]
}

func (h *RequestHeaders) SetHeader(key, value string) {
	if !httputil.IsValidHeaderName(key) {
		panic("invalid HTTP header name")
	}
	if !httputil.IsValidHeaderValue(value) {
		panic("invalid HTTP header value")
	}
	h.setHeaderInternal(key, value)
}

func (h *RequestHeaders) RemoveHeader(key string) {
	it := h.findHeader(key)
	if it != len(*h) {
		copy((*h)[it:], (*h)[it+1:])
		(*h)[len(*h)-1] = Header{}
		*h = (*h)[:len(*h)-1]
	}
}

func (h *RequestHeaders) AddHeaderFromString(headerLine string) {
	keyEndIndex := strings.IndexByte(headerLine, ':')
	if keyEndIndex < 0 {
		return
	}
	if keyEndIndex == 0 {
		return
	}
	headerKey := headerLine[:keyEndIndex]
	if !httputil.IsValidHeaderName(headerKey) {
		return
	}
	valueIndex := keyEndIndex + 1
	if valueIndex < len(headerLine) {
		headerValue := headerLine[valueIndex:]
		headerValue = httputil.TrimLWS(headerValue)
		if !httputil.IsValidHeaderValue(headerValue) {
			return
		}
		h.SetHeader(headerKey, headerValue)
	} else if valueIndex == len(headerLine) {
		h.SetHeader(headerKey, "")
	} else {
		panic("invalid HTTP header value offset")
	}
}

func (h *RequestHeaders) AddHeadersFromString(headers string) {
	for _, header := range base.SplitStringPieceUsingSubstr(headers, "\r\n", base.TrimWhitespace, base.SplitWantNonempty) {
		h.AddHeaderFromString(header)
	}
}

func (h *RequestHeaders) MergeFrom(other RequestHeaders) {
	for _, f := range other {
		h.SetHeader(f.Name, f.Value)
	}
}

func (h RequestHeaders) Clone() RequestHeaders { return append(RequestHeaders(nil), h...) }

func (h RequestHeaders) ToString() string {
	const colon = ": "
	const crNl = "\r\n"
	var inline [128]string
	pieces := inline[:0]
	expectedSize := len(h)*4 + 1
	if expectedSize > cap(pieces) {
		pieces = make([]string, 0, expectedSize)
	}
	for _, header := range h {
		pieces = append(pieces, header.Name, colon, header.Value, crNl)
	}
	pieces = append(pieces, crNl)
	if len(pieces) != expectedSize {
		panic("invalid number of HTTP request header pieces")
	}
	return base.StrCat(pieces)
}

func (h RequestHeaders) findHeader(key string) int {
	for it := range h {
		if base.EqualsCaseInsensitiveASCII(key, h[it].Name) {
			return it
		}
	}
	return len(h)
}

func (h *RequestHeaders) setHeaderInternal(key, value string) {
	it := h.findHeader(key)
	if it != len(*h) {
		(*h)[it].Value = value
	} else {
		*h = append(*h, Header{key, value})
	}
}
