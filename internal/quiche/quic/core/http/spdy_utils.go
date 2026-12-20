// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/spdy_utils.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

// Content-Length is parsed as uint64_t, then stored in int64_t by
// SpdyUtils. The negative initial sentinel is significant for duplicates.
func ExtractContentLengthFromHeaders(contentLength *int64, headers *common.HttpHeaderBlock) bool {
	it := headers.Find("content-length")
	if it == nil {
		return false
	}
	values := strings.Split(it.Value(), "\x00")
	for _, value := range values {
		var newValue uint64
		if !common.SimpleAtoi(value, &newValue) || !common.IsAllDigits(value) {
			return false
		}
		if *contentLength < 0 {
			*contentLength = int64(newValue)
			continue
		}
		if newValue != uint64(*contentLength) {
			return false
		}
	}
	return true
}

func CopyAndValidateHeaders(headerList qpack.QuicHeaderList, contentLength *int64, headers *common.HttpHeaderBlock) bool {
	for _, p := range headerList.Headers {
		name := p.Name
		if name == "" {
			return false
		}
		if common.ContainsUpperCase(name) {
			return false
		}
		headers.AppendValueOrAddHeader(name, p.Value)
	}
	if headers.Contains("content-length") && !ExtractContentLengthFromHeaders(contentLength, headers) {
		return false
	}
	return true
}

// IETF QUIC does not expect the legacy final-offset header.
func CopyAndValidateTrailers(headerList qpack.QuicHeaderList, trailers *common.HttpHeaderBlock) bool {
	for _, p := range headerList.Headers {
		name := p.Name
		if name == "" || name[0] == ':' {
			return false
		}
		if common.ContainsUpperCase(name) {
			return false
		}
		trailers.AppendValueOrAddHeader(name, p.Value)
	}
	return true
}
