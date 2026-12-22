// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon_etc.cc in NaiveProxy v154.0.8037.49-5.

package url

import (
	"strconv"
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
)

func isRemovableURLWhitespace(ch byte) bool {
	return ch == '\r' || ch == '\n' || ch == '\t'
}

func doRemoveURLWhitespace(input string, potentiallyDanglingMarkup *bool) string {
	foundWhitespace := false
	if len(input) >= minimumLengthForSIMD {
		foundWhitespace = strings.IndexByte(input, '\n') >= 0 ||
			strings.IndexByte(input, '\r') >= 0 ||
			strings.IndexByte(input, '\t') >= 0
	} else {
		for i := 0; i < len(input); i++ {
			if !isRemovableURLWhitespace(input[i]) {
				continue
			}
			foundWhitespace = true
			break
		}
	}
	if !foundWhitespace {
		return input
	}

	schemeStart := 0
	for schemeStart < len(input) && isRemovableURLWhitespace(input[schemeStart]) {
		schemeStart++
	}
	trimmed := input[schemeStart:]
	if len(trimmed) > 5 && base.EqualsCaseInsensitiveASCII(trimmed[:5], "data:") {
		return trimmed
	}
	buffer := make([]byte, 0, len(input))
	for i := 0; i < len(input); i++ {
		if !isRemovableURLWhitespace(input[i]) {
			if potentiallyDanglingMarkup != nil && input[i] == '<' {
				*potentiallyDanglingMarkup = true
			}
			buffer = append(buffer, input[i])
		}
	}
	return string(buffer)
}

var schemeCanonical = [128]byte{
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, '+', 0, '-', '.', 0,
	'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 0, 0, 0, 0, 0, 0,
	0, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
	'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 0, 0, 0, 0, 0,
	0, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
	'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 0, 0, 0, 0, 0,
}

func isSchemeFirstChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func doScheme(input *string, output *CanonOutput, outScheme *Component) bool {
	if input == nil || *input == "" {
		*outScheme = Component{len(*output), 0}
		output.pushBack(':')
		return false
	}
	inputValue := *input
	outScheme.Begin = len(*output)
	success := true
	for i := 0; i < len(inputValue); i++ {
		ch := inputValue[i]
		var replacement byte
		if ch < 0x80 {
			if i == 0 {
				if isSchemeFirstChar(ch) {
					replacement = schemeCanonical[ch]
				}
			} else {
				replacement = schemeCanonical[ch]
			}
		}
		if replacement != 0 {
			output.pushBack(replacement)
		} else if ch == '%' {
			success = false
			output.pushBack('%')
		} else {
			success = false
			appendUTF8EscapedChar(inputValue, &i, output)
		}
	}
	outScheme.Len = len(*output) - outScheme.Begin
	output.pushBack(':')
	return success
}

func doUserInfo(username, password *string, output *CanonOutput, outUsername, outPassword *Component) bool {
	if (username == nil || *username == "") && (password == nil || *password == "") {
		outUsername.reset()
		outPassword.reset()
		return true
	}
	outUsername.Begin = len(*output)
	if username != nil && *username != "" {
		doAppendStringOfType(*username, charUserInfo, output)
	}
	outUsername.Len = len(*output) - outUsername.Begin
	if password != nil && *password != "" {
		output.pushBack(':')
		outPassword.Begin = len(*output)
		doAppendStringOfType(*password, charUserInfo, output)
		outPassword.Len = len(*output) - outPassword.Begin
	} else {
		outPassword.reset()
	}
	output.pushBack('@')
	return true
}

func doPort(portView *string, defaultPortForScheme int, output *CanonOutput, outPort *Component) bool {
	if portView == nil {
		outPort.reset()
		return true
	}
	portNum := ParsePort(*portView, Component{0, len(*portView)})
	if portNum == PortUnspecified || portNum == defaultPortForScheme {
		outPort.reset()
		return true
	}
	if portNum == PortInvalid {
		output.pushBack(':')
		outPort.Begin = len(*output)
		appendInvalidNarrowString(*portView, output)
		outPort.Len = len(*output) - outPort.Begin
		return false
	}
	var buf [6]byte
	digits := strconv.AppendInt(buf[:0], int64(portNum), 10)
	output.pushBack(':')
	outPort.Begin = len(*output)
	output.append(string(digits))
	outPort.Len = len(*output) - outPort.Begin
	return true
}

var shouldEscapeCharInFragment = [128]bool{
	true, true, true, true, true, true, true, true,
	true, true, true, true, true, true, true, true,
	true, true, true, true, true, true, true, true,
	true, true, true, true, true, true, true, true,
	true, false, true, false, false, false, false, false,
	false, false, false, false, false, false, false, false,
	false, false, false, false, false, false, false, false,
	false, false, false, false, true, false, true, false,
	false, false, false, false, false, false, false, false,
	false, false, false, false, false, false, false, false,
	false, false, false, false, false, false, false, false,
	false, false, false, false, false, false, false, false,
	true, false, false, false, false, false, false, false,
	false, false, false, false, false, false, false, false,
	false, false, false, false, false, false, false, false,
	false, false, false, false, false, false, false, true,
}

func doCanonicalizeRef(input *string, output *CanonOutput, outRef *Component) {
	if input == nil {
		outRef.reset()
		return
	}
	inputValue := *input
	output.pushBack('#')
	outRef.Begin = len(*output)
	for i := 0; i < len(inputValue); i++ {
		currentChar := inputValue[i]
		if currentChar < 0x80 {
			if shouldEscapeCharInFragment[currentChar] {
				AppendEscapedChar(inputValue[i], output)
			} else {
				output.pushBack(inputValue[i])
			}
		} else {
			appendUTF8EscapedChar(inputValue, &i, output)
		}
	}
	outRef.Len = len(*output) - outRef.Begin
}

func canonicalSchemeChar(ch byte) byte {
	if ch >= 0x80 {
		return 0
	}
	return schemeCanonical[ch]
}
