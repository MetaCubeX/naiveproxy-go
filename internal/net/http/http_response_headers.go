// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_response_headers.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
)

func hasEmbeddedNulls(str string) bool {
	return strings.IndexByte(str, 0) >= 0
}

func checkDoesNotHaveEmbeddedNulls(str string) {
	base.Check(!hasEmbeddedNulls(str), "embedded NUL in HTTP status")
}

func removeLeadingSpaces(s *string) {
	*s = strings.TrimLeft(*s, " ")
}

func parseStatus(status string, appendTo *strings.Builder) int {
	removeLeadingSpaces(&status)
	firstNonDigit := 0
	for firstNonDigit < len(status) && base.IsASCIIDigit(status[firstNonDigit]) {
		firstNonDigit++
	}
	if firstNonDigit == 0 {
		appendTo.WriteString(" 200")
		return 200
	}
	appendTo.WriteByte(' ')
	appendTo.WriteString(status[:firstNonDigit])
	// Oversized status codes use the saturated value even on overflow.
	responseCode, _ := base.StringToInt(status[:firstNonDigit])
	base.Check(responseCode >= 0, "negative HTTP response code")
	status = status[firstNonDigit:]
	removeLeadingSpaces(&status)
	status = strings.TrimRight(status, " ")
	if status == "" {
		return responseCode
	}
	checkDoesNotHaveEmbeddedNulls(status)
	appendTo.WriteByte(' ')
	appendTo.WriteString(status)
	return responseCode
}

type parsedHeader struct {
	nameBegin, nameEnd   int
	valueBegin, valueEnd int
}

// A continuation holds another comma-separated value of its previous field.
func (p parsedHeader) isContinuation() bool { return p.nameBegin == p.nameEnd }

type ResponseHeaders struct {
	parsed     []parsedHeader
	rawHeaders string
	StatusCode int
	Version    Version
	StatusLine string // View returned by GetStatusLine, backed by rawHeaders.
}

func parseRawHeaders(rawInput string) *ResponseHeaders {
	h := &ResponseHeaders{StatusCode: -1}
	h.parse(rawInput)
	return h
}

func tryToCreate(input string) *ResponseHeaders {
	if hasEmbeddedNulls(input) || len(input) > 1<<31-1 {
		return nil
	}
	return parseRawHeaders(assembleRawHeaders(input))
}

func (h *ResponseHeaders) mergeWithHeaders(rawHeaders string, headersToRemove map[string]struct{}) {
	var merged strings.Builder
	merged.Grow(len(h.rawHeaders))
	merged.WriteString(rawHeaders)
	for i := 0; i < len(h.parsed); i++ {
		k := i + 1
		for k < len(h.parsed) && h.parsed[k].isContinuation() {
			k++
		}
		k--
		name := base.ToLowerASCII(h.headerName(h.parsed[i]))
		if _, remove := headersToRemove[name]; !remove {
			merged.WriteString(h.subrange(h.parsed[i].nameBegin, h.parsed[k].valueEnd))
			merged.WriteByte(0)
		}
		i = k
	}
	merged.WriteByte(0)
	h.rawHeaders = ""
	h.parsed = h.parsed[:0]
	h.parse(merged.String())
}

func (h *ResponseHeaders) removeHeaders(headerNames []string) {
	newRawHeaders := h.StatusLine + "\x00"
	toRemove := make(map[string]struct{}, len(headerNames))
	for _, headerName := range headerNames {
		toRemove[base.ToLowerASCII(headerName)] = struct{}{}
	}
	h.mergeWithHeaders(newRawHeaders, toRemove)
}

func (h *ResponseHeaders) parse(rawInput string) {
	var rawHeaders strings.Builder
	rawHeaders.Grow(len(rawInput))
	lineEnd := strings.IndexByte(rawInput, 0)
	hasHeaders := lineEnd >= 0 && lineEnd+1 != len(rawInput) && rawInput[lineEnd+1] != 0
	statusLine := rawInput
	if lineEnd >= 0 {
		statusLine = rawInput[:lineEnd]
	}
	h.parseStatusLine(statusLine, hasHeaders, &rawHeaders)
	rawHeaders.WriteByte(0)
	if lineEnd < 0 {
		rawHeaders.WriteByte(0)
		h.rawHeaders = rawHeaders.String()
		h.StatusLine = h.rawHeaders[:len(h.rawHeaders)-2]
		return
	}
	statusLineLen := rawHeaders.Len()
	rawHeaders.WriteString(rawInput[lineEnd+1:])
	for !strings.HasSuffix(rawHeaders.String(), "\x00\x00") {
		rawHeaders.WriteByte(0)
	}
	h.rawHeaders = rawHeaders.String()
	h.StatusLine = h.rawHeaders[:statusLineLen-1]
	headers := newHeadersIterator(h.rawHeaders[statusLineLen:], "\x00")
	for headers.getNext() {
		h.addHeader(statusLineLen+headers.nameBegin, statusLineLen+headers.nameEnd, statusLineLen+headers.valuesBegin, statusLineLen+headers.valuesEnd)
	}
}

func (h *ResponseHeaders) GetNormalizedHeader(name string) (string, bool) {
	var value strings.Builder
	found := false
	for i := 0; i < len(h.parsed); {
		i = h.findHeader(i, name)
		if i < 0 {
			break
		}
		if found {
			value.WriteString(", ")
		} else {
			found = true
		}
		valueBegin := h.parsed[i].valueBegin
		valueEnd := h.parsed[i].valueEnd
		i++
		for i < len(h.parsed) && h.parsed[i].isContinuation() {
			valueEnd = h.parsed[i].valueEnd
			i++
		}
		value.WriteString(h.subrange(valueBegin, valueEnd))
	}
	return value.String(), found
}

func (h *ResponseHeaders) enumerateHeaderLines(iter *int) (Header, bool) {
	i := *iter
	if i == len(h.parsed) {
		return Header{}, false
	}
	name := h.headerName(h.parsed[i])
	valueBegin := h.parsed[i].valueBegin
	valueEnd := h.parsed[i].valueEnd
	i++
	for i < len(h.parsed) && h.parsed[i].isContinuation() {
		valueEnd = h.parsed[i].valueEnd
		i++
	}
	*iter = i
	return Header{name, h.subrange(valueBegin, valueEnd)}, true
}

func (h *ResponseHeaders) EnumerateHeader(iter *int, name string) (string, bool) {
	var i int
	if iter == nil || *iter == 0 {
		i = h.findHeader(0, name)
	} else {
		i = *iter
		if i >= len(h.parsed) {
			i = -1
		} else if !h.parsed[i].isContinuation() {
			i = h.findHeader(i, name)
		}
	}
	if i < 0 {
		return "", false
	}
	if iter != nil {
		*iter = i + 1
	}
	return h.headerValue(h.parsed[i]), true
}

func (h *ResponseHeaders) HasHeaderValue(name, value string) bool {
	var iter int
	for {
		current, ok := h.EnumerateHeader(&iter, name)
		if !ok {
			return false
		}
		if base.EqualsCaseInsensitiveASCII(value, current) {
			return true
		}
	}
}

func (h *ResponseHeaders) HasHeader(name string) bool {
	return h.findHeader(0, name) >= 0
}

func parseVersion(line string) Version {
	p := 0
	if !base.StartsWith(line, "http", base.InsensitiveASCII) {
		return 0
	}
	p += 4
	if p >= len(line) || line[p] != '/' {
		return 0
	}
	dot := strings.IndexByte(line[p:], '.')
	if dot < 0 || p+dot+1 == len(line) {
		return 0
	}
	dot += p
	p++
	dot++
	if !(base.IsASCIIDigit(line[p]) && base.IsASCIIDigit(line[dot])) {
		return 0
	}
	major := uint16(line[p] - '0')
	minor := uint16(line[dot] - '0')
	return newVersion(major, minor)
}

func (h *ResponseHeaders) parseStatusLine(line string, hasHeaders bool, rawHeaders *strings.Builder) {
	parsedHTTPVersion := parseVersion(line)
	if parsedHTTPVersion == HTTP09 && !hasHeaders {
		h.Version = HTTP09
		rawHeaders.WriteString("HTTP/0.9")
	} else if parsedHTTPVersion == HTTP20 {
		h.Version = HTTP20
		rawHeaders.WriteString("HTTP/2.0")
	} else if parsedHTTPVersion >= HTTP11 {
		h.Version = HTTP11
		rawHeaders.WriteString("HTTP/1.1")
	} else {
		h.Version = HTTP10
		rawHeaders.WriteString("HTTP/1.0")
	}
	space := strings.IndexByte(line, ' ')
	if space < 0 {
		rawHeaders.WriteString(" 200 OK")
		h.StatusCode = 200
		return
	}
	h.StatusCode = parseStatus(line[space+1:], rawHeaders)
}

func (h *ResponseHeaders) findHeader(from int, search string) int {
	for i := from; i < len(h.parsed); i++ {
		if h.parsed[i].isContinuation() {
			continue
		}
		name := h.headerName(h.parsed[i])
		if base.EqualsCaseInsensitiveASCII(search, name) {
			return i
		}
	}
	return -1
}

func (h *ResponseHeaders) subrange(begin, end int) string {
	return h.rawHeaders[begin:end]
}

func (h *ResponseHeaders) headerName(p parsedHeader) string {
	return h.subrange(p.nameBegin, p.nameEnd)
}
func (h *ResponseHeaders) headerValue(p parsedHeader) string {
	return h.subrange(p.valueBegin, p.valueEnd)
}

// Parse always uses ContainsCommas::kMaybe. The response builder is
// disabled for the proxy client.
func (h *ResponseHeaders) addHeader(nameBegin, nameEnd, valuesBegin, valuesEnd int) {
	if valuesBegin == valuesEnd || IsNonCoalescingHeader(h.subrange(nameBegin, nameEnd)) {
		h.addToParsed(nameBegin, nameEnd, valuesBegin, valuesEnd)
	} else {
		values := h.subrange(valuesBegin, valuesEnd)
		it := newValuesIterator(values, ',', false)
		for it.getNext() {
			valueBegin := valuesBegin + it.valueBegin
			valueEnd := valuesBegin + it.valueEnd
			h.addToParsed(nameBegin, nameEnd, valueBegin, valueEnd)
			nameBegin, nameEnd = valuesEnd, valuesEnd
		}
	}
}

func (h *ResponseHeaders) addToParsed(nameBegin, nameEnd, valueBegin, valueEnd int) {
	h.parsed = append(h.parsed, parsedHeader{nameBegin, nameEnd, valueBegin, valueEnd})
}

func (h *ResponseHeaders) IsKeepAlive() bool {
	connectionHeaders := [...]string{"connection", "proxy-connection"}
	type keepAliveToken struct {
		token     string
		keepAlive bool
	}
	keepAliveTokens := [...]keepAliveToken{{"keep-alive", true}, {"close", false}}
	if h.Version < HTTP10 {
		return false
	}
	for _, header := range connectionHeaders {
		var iterator int
		for {
			token, ok := h.EnumerateHeader(&iterator, header)
			if !ok {
				break
			}
			for _, entry := range keepAliveTokens {
				if base.EqualsCaseInsensitiveASCII(token, entry.token) {
					return entry.keepAlive
				}
			}
		}
	}
	return h.Version != HTTP10
}

func (h *ResponseHeaders) GetContentLength() (int64, bool) {
	result, ok := h.getInt64HeaderValue("content-length")
	if ok {
		// The stream parser consumes a signed int64. GetInt64HeaderValue
		// has already excluded negative sizes before ByteSize construction.
		return result, true
	}
	return 0, false
}

func (h *ResponseHeaders) getInt64HeaderValue(header string) (int64, bool) {
	var iter int
	value, ok := h.EnumerateHeader(&iter, header)
	if !ok || value == "" {
		return 0, false
	}
	if value[0] == '+' {
		return 0, false
	}
	result, valid := base.StringToInt64(value)
	if !valid || result < 0 {
		return 0, false
	}
	return result, true
}

func (h *ResponseHeaders) IsChunkEncoded() bool {
	return h.Version >= HTTP11 && h.HasHeaderValue("Transfer-Encoding", "chunked")
}
