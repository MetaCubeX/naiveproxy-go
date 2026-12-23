// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon_host.cc in NaiveProxy v154.0.8037.49-5.

package url

const hostEsc = 0xff

var hostCharLookup = [128]byte{
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	hostEsc, '!', '"', 0, '$', 0, '&', '\'', '(', ')', hostEsc, '+', ',', '-', '.', 0,
	'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ':', ';', 0, '=', 0, 0,
	0, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
	'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', '[', 0, ']', 0, '_',
	'`', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
	'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', '{', 0, '}', '~', 0,
}

const forbiddenHost byte = 0x1

var hostCharacterTable = [128]byte{
	forbiddenHost, 0, 0, 0, 0, 0, 0, 0,
	0, forbiddenHost, forbiddenHost, 0, 0, forbiddenHost, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	forbiddenHost, 0, 0, forbiddenHost, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, forbiddenHost,
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, forbiddenHost, 0, forbiddenHost, 0, forbiddenHost, forbiddenHost,
	forbiddenHost, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, forbiddenHost, forbiddenHost, forbiddenHost, forbiddenHost, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, forbiddenHost, 0, 0, 0,
}

func isForbiddenHostCodePoint(ch byte) bool {
	return ch <= 0x7f && hostCharacterTable[ch]&forbiddenHost != 0
}

const (
	maxHostLength       = 253
	maxHostBufferLength = maxHostLength * 5
	tempHostBufferLen   = 1024
)

func scanHostname(host string) (hasNonASCII, hasEscaped bool) {
	for i := 0; i < len(host); i++ {
		ch := host[i]
		if ch >= 0x80 {
			hasNonASCII = true
		} else if ch == '%' {
			hasEscaped = true
		}
	}
	return hasNonASCII, hasEscaped
}

func doSimpleHost[I string | []uint16, O byte | uint16](host I, output *[]O, hasNonASCII *bool) bool {
	*hasNonASCII = false
	success := true
	for i := 0; i < len(host); i++ {
		source := codeUnitAt(host, i)
		if source == '%' {
			var decoded byte
			if !decodeEscaped(host, &i, &decoded) {
				AppendEscapedChar('%', output)
				success = false
				continue
			}
			source = uint16(decoded)
		}
		if source < 0x80 {
			replacement := hostCharLookup[source]
			if replacement == 0 {
				AppendEscapedChar(byte(source), output)
				success = false
			} else if replacement == hostEsc {
				// kDisallowSpaceCharacterInURLHostParsing is disabled.
				AppendEscapedChar(byte(source), output)
			} else {
				*output = append(*output, O(replacement))
			}
		} else {
			*output = append(*output, O(source))
			*hasNonASCII = true
		}
	}
	return success
}

func doIDNHost(hostView []uint16, output *CanonOutput) bool {
	originalOutputLen := len(*output)
	var buf [tempHostBufferLen]uint16
	urlEscapedHost := buf[:0]
	var hasNonASCII bool
	doSimpleHost(hostView, &urlEscapedHost, &hasNonASCII)
	if len(urlEscapedHost) > maxHostBufferLength {
		appendInvalidNarrowStringW(hostView, output)
		return false
	}

	var wideOutput []uint16
	if !idnToASCII(urlEscapedHost, &wideOutput) {
		appendInvalidNarrowStringW(hostView, output)
		return false
	}
	success := doSimpleHost(wideOutput, (*[]byte)(output), &hasNonASCII)
	if hasNonASCII {
		*output = (*output)[:originalOutputLen]
		appendInvalidNarrowStringW(wideOutput, output)
		return false
	}
	return success
}

func doComplexHost(host string, hasNonASCII, hasEscaped bool, output *CanonOutput) bool {
	beginLength := len(*output)
	var utf8Source string
	areAllEscapedValid := true
	if hasEscaped {
		if !doSimpleHost(host, (*[]byte)(output), &hasNonASCII) {
			areAllEscapedValid = false
		}
		if !hasNonASCII {
			return areAllEscapedValid
		}
		utf8Source = string((*output)[beginLength:])
	} else {
		utf8Source = host
	}
	var buf [tempHostBufferLen]uint16
	utf16 := buf[:0]
	if !convertUTF8ToUTF16(utf8Source, &utf16) {
		// utf8Source already owns a copy if it came from output.
		*output = (*output)[:beginLength]
		appendInvalidNarrowString(utf8Source, output)
		return false
	}
	*output = (*output)[:beginLength]
	return doIDNHost(utf16, output) && areAllEscapedValid
}

func doHostSubstring(host string, output *CanonOutput) bool {
	hasNonASCII, hasEscaped := scanHostname(host)
	if hasNonASCII || hasEscaped {
		return doComplexHost(host, hasNonASCII, hasEscaped, output)
	}
	success := doSimpleHost(host, (*[]byte)(output), &hasNonASCII)
	return success
}

func doOpaqueHost(host string, output *CanonOutput) bool {
	hostLen := len(host)
	for i := 0; i < hostLen; i++ {
		ch := host[i]
		if ch != '[' && ch != ']' && ch != ':' && isForbiddenHostCodePoint(ch) {
			return false
		}
		if isInC0ControlPercentEncodeSet(ch) {
			appendUTF8EscapedChar(host, &i, output)
		} else {
			output.pushBack(ch)
		}
	}
	return true
}

func doHost(spec string, host Component, canonMode CanonMode, output *CanonOutput, hostInfo *CanonHostInfo) {
	outputBegin := len(*output)
	if host.IsEmpty() {
		hostInfo.Family = Neutral
		if host.Begin != 0 && host.Len == 0 {
			hostInfo.OutHost = Component{outputBegin, 0}
		} else {
			hostInfo.OutHost.reset()
		}
		return
	}
	hostView := host.AsViewOn(spec)
	var success bool
	if canonMode == canonSpecialURL || canonMode == canonFileURL {
		success = doHostSubstring(hostView, output)
	} else {
		success = doOpaqueHost(hostView, output)
	}
	if success {
		var buffer [64]byte
		canonIP := CanonOutput(buffer[:0])
		outputView := string((*output)[outputBegin:])
		if canonMode == canonSpecialURL || canonMode == canonFileURL {
			canonicalizeIPAddress(outputView, &canonIP, hostInfo)
		} else {
			doCanonicalizeIPv6Address(outputView, &canonIP, hostInfo)
		}
		if hostInfo.IsIPAddress() {
			*output = (*output)[:outputBegin]
			output.append(string(canonIP))
		}
	} else {
		hostInfo.Family = Broken
	}
	hostInfo.OutHost = makeRange(outputBegin, len(*output))
}

func CanonicalizeSpecialHost(spec string, host Component, output *CanonOutput, outHost *Component) bool {
	var hostInfo CanonHostInfo
	doHost(spec, host, canonSpecialURL, output, &hostInfo)
	*outHost = hostInfo.OutHost
	return hostInfo.Family != Broken
}

func canonicalizeFileHost(spec string, host Component, output *CanonOutput, outHost *Component) bool {
	var hostInfo CanonHostInfo
	doHost(spec, host, canonFileURL, output, &hostInfo)
	*outHost = hostInfo.OutHost
	return hostInfo.Family != Broken
}

func canonicalizeNonSpecialHost(spec string, host Component, output *CanonOutput, outHost *Component) bool {
	var hostInfo CanonHostInfo
	doHost(spec, host, canonNonSpecialURL, output, &hostInfo)
	*outHost = hostInfo.OutHost
	return hostInfo.Family != Broken
}

func CanonicalizeSpecialHostVerbose(spec string, host Component, output *CanonOutput, hostInfo *CanonHostInfo) {
	doHost(spec, host, canonSpecialURL, output, hostInfo)
}

func canonicalizeFileHostVerbose(spec string, host Component, output *CanonOutput, hostInfo *CanonHostInfo) {
	doHost(spec, host, canonFileURL, output, hostInfo)
}

// CanonicalizeHostSubstring appends a single host component without IP parsing.
func CanonicalizeHostSubstring(hostView string, output *CanonOutput) bool {
	return doHostSubstring(hostView, output)
}
