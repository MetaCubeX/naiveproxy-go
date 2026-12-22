// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/strings/string_tokenizer.h in NaiveProxy v154.0.8037.49-5.

package base

import "strings"

// StringViewTokenizer is the byte tokenizer with kIncludeInTokens used
// by HttpUtil. The token boundaries index the original string.
type StringViewTokenizer struct {
	input                string
	TokenBegin, TokenEnd int
	delims               string
	QuoteChars           string
	ReturnEmptyTokens    bool
	tokenIsDelim         bool
}

func NewStringViewTokenizer(input, delims string) StringViewTokenizer {
	var t StringViewTokenizer
	t.init(input, delims)
	return t
}

func (t *StringViewTokenizer) GetNext() bool {
	if t.QuoteChars == "" && !t.ReturnEmptyTokens {
		return t.quickGetNext()
	}
	return t.fullGetNext()
}

func (t *StringViewTokenizer) Token() string { return t.input[t.TokenBegin:t.TokenEnd] }

func (t *StringViewTokenizer) init(input, delims string) {
	t.input = input
	t.TokenBegin = 0
	t.TokenEnd = 0
	t.delims = delims
	t.ReturnEmptyTokens = false
	t.tokenIsDelim = true
}

func (t *StringViewTokenizer) quickGetNext() bool {
	t.tokenIsDelim = false
	for {
		t.TokenBegin = t.TokenEnd
		if t.TokenEnd == len(t.input) {
			t.tokenIsDelim = true
			return false
		}
		t.TokenEnd++
		if !t.isDelim(t.input[t.TokenBegin]) {
			break
		}
	}
	for t.TokenEnd != len(t.input) && !t.isDelim(t.input[t.TokenEnd]) {
		t.TokenEnd++
	}
	return true
}

func (t *StringViewTokenizer) fullGetNext() bool {
	var state advanceState
	for {
		if t.tokenIsDelim {
			t.tokenIsDelim = false
			t.TokenBegin = t.TokenEnd
			for t.TokenEnd != len(t.input) && t.advanceOne(&state, t.input[t.TokenEnd]) {
				t.TokenEnd++
			}
			if t.TokenBegin != t.TokenEnd || t.ReturnEmptyTokens {
				return true
			}
		}
		t.tokenIsDelim = true
		t.TokenBegin = t.TokenEnd
		if t.TokenEnd == len(t.input) {
			return false
		}
		t.TokenEnd++
	}
}

func (t *StringViewTokenizer) isDelim(c byte) bool { return strings.IndexByte(t.delims, c) >= 0 }
func (t *StringViewTokenizer) isQuote(c byte) bool { return strings.IndexByte(t.QuoteChars, c) >= 0 }

type advanceState struct {
	inQuote, inEscape bool
	quoteChar         byte
}

func (t *StringViewTokenizer) advanceOne(state *advanceState, c byte) bool {
	if state.inQuote {
		if state.inEscape {
			state.inEscape = false
		} else if c == '\\' {
			state.inEscape = true
		} else if c == state.quoteChar {
			state.inQuote = false
		}
	} else {
		if t.isDelim(c) {
			return false
		}
		state.quoteChar = c
		state.inQuote = t.isQuote(c)
	}
	return true
}
