// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_http_utils.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
)

const expectedRawHeaderSize = 4035

func addUniqueSpdyHeader(name, value string, headers *common.HttpHeaderBlock) {
	if !headers.Insert(name, value) {
		panic("duplicate SPDY request header")
	}
}

func spdyHeadersToHttpResponseHeadersUsingFeatures(headers *common.HttpHeaderBlock) (*ResponseHeaders, error) {
	// kSpdyHeadersToHttpResponseUseBuilder is disabled in this build.
	return spdyHeadersToHttpResponseHeadersUsingRawString(headers)
}

func spdyHeadersToHttpResponse(headers *common.HttpHeaderBlock, response *responseInfo) error {
	h, err := spdyHeadersToHttpResponseHeadersUsingFeatures(headers)
	if err != nil {
		return err
	}
	response.headers = h
	response.wasFetchedViaSpdy = true
	return nil
}

func spdyHeadersToHttpResponseHeadersUsingRawString(headers *common.HttpHeaderBlock) (*ResponseHeaders, error) {
	if headers == nil {
		return nil, netbase.ERR_INCOMPLETE_HTTP2_HEADERS
	}
	it := headers.Find(wire.HTTP2StatusHeader)
	if it == nil {
		return nil, netbase.ERR_INCOMPLETE_HTTP2_HEADERS
	}
	status := it.Value()
	var rawHeaders strings.Builder
	rawHeaders.Grow(expectedRawHeaderSize)
	base.StrAppend(&rawHeaders, []string{"HTTP/1.1 ", status, "\x00"})
	for it := headers.Begin(); it != headers.End(); it.Next() {
		field := it.Header()
		name, value := field.Name, field.Value
		if name[0] == ':' {
			continue
		}
		start := 0
		for {
			end := strings.IndexByte(value[start:], 0)
			var tval string
			if end >= 0 {
				end += start
				tval = value[start:end]
			} else {
				tval = value[start:]
			}
			base.StrAppend(&rawHeaders, []string{name, ":", tval, "\x00"})
			start = end + 1
			if end < 0 {
				break
			}
		}
	}

	responseHeaders := parseRawHeaders(rawHeaders.String())
	if headersContainMultipleCopiesOfField(responseHeaders, "location") {
		return nil, netbase.ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION
	}
	if headersContainMultipleCopiesOfField(responseHeaders, "content-disposition") {
		return nil, netbase.ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_DISPOSITION
	}
	return responseHeaders, nil
}

// Neither SpdyProxyClientSocket nor QuicProxyClientSocket supplies a
// priority here. The priority field in a preamble is supplied explicitly.
func createSpdyHeadersFromHttpRequest(info *requestInfo, requestHeaders RequestHeaders, headers *common.HttpHeaderBlock) {
	headers.Insert(wire.HTTP2MethodHeader, info.method)
	if info.method == "CONNECT" {
		headers.Insert(wire.HTTP2AuthorityHeader, netbase.GetHostAndPort(info.url))
	} else {
		headers.Insert(wire.HTTP2AuthorityHeader, netbase.GetHostAndOptionalPort(info.url))
		headers.Insert(wire.HTTP2SchemeHeader, info.url.Scheme())
		headers.Insert(wire.HTTP2PathHeader, info.url.PathForRequestPiece())
	}

	it := newRequestHeadersIterator(requestHeaders)
	for it.getNext() {
		name := base.LowerASCII(it.name())
		if name == "" || name[0] == ':' || name == "connection" ||
			name == "proxy-connection" || name == "transfer-encoding" ||
			name == "host" {
			continue
		}
		addUniqueSpdyHeader(name, it.value(), headers)
	}
}
