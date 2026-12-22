// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_util.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/httputil"
)

func IsNonCoalescingHeader(name string) bool {
	nonCoalescingHeaders := [...]string{
		"date", "expires", "last-modified",
		"location",
		"retry-after", "set-cookie",
		"www-authenticate", "proxy-authenticate",
		"strict-transport-security",
	}
	for _, header := range nonCoalescingHeaders {
		if base.EqualsCaseInsensitiveASCII(name, header) {
			return true
		}
	}
	return false
}

func isQuote(c byte) bool { return c == '"' }

// Proxy challenge parameters use Unquote with strict_quotes=false.
func unquoteImpl(str string, out *string) bool {
	if len(str) == 0 {
		return false
	}
	if !isQuote(str[0]) {
		return false
	}
	if len(str) < 2 || str[0] != str[len(str)-1] {
		return false
	}
	str = str[1 : len(str)-1]
	prevEscape := false
	var unescaped strings.Builder
	for i := 0; i < len(str); i++ {
		c := str[i]
		if c == '\\' && !prevEscape {
			prevEscape = true
			continue
		}
		prevEscape = false
		unescaped.WriteByte(c)
	}
	*out = unescaped.String()
	return true
}

func unquote(str string) string {
	var result string
	if !unquoteImpl(str, &result) {
		return str
	}
	return result
}

func locateStartOfStatusLine(buf []byte) int {
	const slop = 4
	const httpLen = 4
	if len(buf) >= httpLen {
		iMax := len(buf) - httpLen
		if iMax > slop {
			iMax = slop
		}
		for i := 0; i <= iMax; i++ {
			if base.EqualsCaseInsensitiveASCII(string(buf[i:i+httpLen]), "http") {
				return i
			}
		}
	}
	return -1
}

// LocateEndOfHeadersHelper is called with accept_empty_header_list=false
// for response headers. The proxy never parses additional HTTP/1 trailers.
func locateEndOfHeaders(buf []byte, i int) int {
	var lastC byte
	wasLF := false
	for ; i < len(buf); i++ {
		c := buf[i]
		if c == '\n' {
			if wasLF {
				return i + 1
			}
			wasLF = true
		} else if c != '\r' || lastC != '\n' {
			wasLF = false
		}
		lastC = c
	}
	return -1
}

func isLineSegmentContinuable(line string) bool {
	if len(line) == 0 {
		return false
	}
	colon := strings.IndexByte(line, ':')
	if colon < 0 {
		return false
	}
	name := line[:colon]
	if name == "" {
		return false
	}
	if httputil.IsLWS(name[0]) {
		return false
	}
	return true
}

func findStatusLineEnd(str string) int {
	i := strings.IndexAny(str, "\r\n")
	if i < 0 {
		return len(str)
	}
	return i
}

func removeLeadingNonLWS(str string) string {
	for i := 0; i < len(str); i++ {
		if !httputil.IsLWS(str[i]) {
			return str[i:]
		}
	}
	return ""
}

// AssembleRawHeaders unfolds line continuations before filtering invalid
// field names. Raw headers use NUL delimiters and end in two NULs.
func assembleRawHeaders(input string) string {
	var rawHeaders strings.Builder
	rawHeaders.Grow(len(input))
	statusBeginOffset := locateStartOfStatusLine([]byte(input))
	if statusBeginOffset >= 0 {
		input = input[statusBeginOffset:]
	}
	statusLineEnd := findStatusLineEnd(input)
	rawHeaders.WriteString(input[:statusLineEnd])
	input = input[statusLineEnd:]
	lines := base.NewStringViewTokenizer(input, "\r\n")
	prevLineContinuable := false
	for lines.GetNext() {
		line := lines.Token()
		if prevLineContinuable && httputil.IsLWS(line[0]) {
			rawHeaders.WriteByte(' ')
			rawHeaders.WriteString(removeLeadingNonLWS(line))
		} else {
			rawHeaders.WriteByte('\n')
			rawHeaders.WriteString(line)
			prevLineContinuable = isLineSegmentContinuable(line)
		}
	}
	rawHeaders.WriteString("\n\n")
	raw := strings.ReplaceAll(rawHeaders.String(), "\x00", "")
	return strings.ReplaceAll(raw, "\n", "\x00")
}

type headersIterator struct {
	headers                string
	lines                  base.StringViewTokenizer
	nameBegin, nameEnd     int
	valuesBegin, valuesEnd int
}

func newHeadersIterator(headers, lineDelimiter string) headersIterator {
	return headersIterator{headers: headers, lines: base.NewStringViewTokenizer(headers, lineDelimiter)}
}

func (it *headersIterator) getNext() bool {
	for it.lines.GetNext() {
		it.nameBegin = it.lines.TokenBegin
		it.valuesEnd = it.lines.TokenEnd
		colon := strings.IndexByte(it.lines.Token(), ':')
		if colon < 0 {
			continue
		}
		colon += it.nameBegin
		it.nameEnd = colon
		if it.nameBegin == it.nameEnd || httputil.IsLWS(it.headers[it.nameBegin]) {
			continue
		}
		it.nameBegin, it.nameEnd = httputil.TrimLWSOffsets(it.headers, it.nameBegin, it.nameEnd)
		base.Check(it.nameBegin < it.nameEnd, "empty HTTP header name after trimming")
		if !httputil.IsToken(it.headers[it.nameBegin:it.nameEnd]) {
			continue
		}
		it.valuesBegin = colon + 1
		it.valuesBegin, it.valuesEnd = httputil.TrimLWSOffsets(it.headers, it.valuesBegin, it.valuesEnd)
		return true
	}
	return false
}

type valuesIterator struct {
	values               string
	ignoreEmptyValues    bool
	tokenizer            base.StringViewTokenizer
	valueBegin, valueEnd int
}

func newValuesIterator(values string, delimiter byte, ignoreEmptyValues bool) valuesIterator {
	it := valuesIterator{values: values, ignoreEmptyValues: ignoreEmptyValues, tokenizer: base.NewStringViewTokenizer(values, string([]byte{delimiter}))}
	it.tokenizer.QuoteChars = "\""
	if !it.ignoreEmptyValues {
		it.tokenizer.ReturnEmptyTokens = true
	}
	return it
}

func (it *valuesIterator) getNext() bool {
	for it.tokenizer.GetNext() {
		it.valueBegin = it.tokenizer.TokenBegin
		it.valueEnd = it.tokenizer.TokenEnd
		it.valueBegin, it.valueEnd = httputil.TrimLWSOffsets(it.values, it.valueBegin, it.valueEnd)
		if !it.ignoreEmptyValues || it.valueBegin != it.valueEnd {
			return true
		}
	}
	return false
}

func (it *valuesIterator) value() string { return it.values[it.valueBegin:it.valueEnd] }

type nameValuePairsIterator struct {
	props          valuesIterator
	valid          bool
	name, rawValue string
	unquotedValue  string
	valueIsQuoted  bool
}

// The proxy uses the defaults Values::REQUIRED and Quotes::NOT_STRICT.
func newNameValuePairsIterator(value string, delimiter byte) nameValuePairsIterator {
	return nameValuePairsIterator{
		props: newValuesIterator(value, delimiter, true),
		valid: true,
	}
}

func (it *nameValuePairsIterator) value() string {
	if it.valueIsQuoted {
		return it.unquotedValue
	}
	return it.rawValue
}

func (it *nameValuePairsIterator) getNext() bool {
	base.Check(it.valid, "invalid name/value pair iterator")
	if it.props.getNext() {
		it.valid = it.parseNameValuePair(it.props.value())
		if it.valid {
			return true
		}
	}
	it.name = ""
	it.rawValue = ""
	it.unquotedValue = ""
	it.valueIsQuoted = false
	return false
}

func (it *nameValuePairsIterator) parseNameValuePair(nameValuePair string) bool {
	equals := strings.IndexByte(nameValuePair, '=')
	if equals == 0 {
		return false
	}
	if equals < 0 {
		return false
	}
	it.name = httputil.TrimLWS(nameValuePair[:equals])
	it.rawValue = ""
	it.valueIsQuoted = false
	it.unquotedValue = ""
	for i := 0; i < len(it.name); i++ {
		if isQuote(it.name[i]) {
			return false
		}
	}
	it.rawValue = httputil.TrimLWS(nameValuePair[equals+1:])
	if it.rawValue == "" {
		return false
	}
	if isQuote(it.rawValue[0]) {
		it.valueIsQuoted = true
		if it.rawValue[0] != it.rawValue[len(it.rawValue)-1] || len(it.rawValue) == 1 {
			it.valueIsQuoted = false
			it.rawValue = it.rawValue[1:]
		} else {
			it.unquotedValue = unquote(it.rawValue)
		}
	}
	return true
}

func headersContainMultipleCopiesOfField(headers *ResponseHeaders, fieldName string) bool {
	var it int
	fieldValue, ok := headers.EnumerateHeader(&it, fieldName)
	if !ok {
		return false
	}
	for {
		fieldValue2, ok := headers.EnumerateHeader(&it, fieldName)
		if !ok {
			break
		}
		if fieldValue != fieldValue2 {
			return true
		}
	}
	return false
}
