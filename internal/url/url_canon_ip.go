// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon_ip.{h,cc} in NaiveProxy v154.0.8037.49-5.

package url

import (
	"strconv"
	"strings"
)

func baseForType(kind sharedCharTypes) int {
	switch kind {
	case charHex:
		return 16
	case charDec:
		return 10
	case charOct:
		return 8
	default:
		return 0
	}
}

func ipv4ComponentToNumber(component string, number *uint32) HostFamily {
	if len(component) == 0 {
		return Neutral
	}
	var base sharedCharTypes
	basePrefixLen := 0
	if component[0] == '0' {
		if len(component) == 1 {
			base = charDec
		} else if component[1] == 'X' || component[1] == 'x' {
			base = charHex
			basePrefixLen = 2
		} else {
			base = charOct
			basePrefixLen = 1
		}
	} else {
		base = charDec
	}
	for basePrefixLen < len(component) && component[basePrefixLen] == '0' {
		basePrefixLen++
	}
	const maxComponentLen = 16
	var buf [maxComponentLen]byte
	destI := 0
	mayBeBrokenOctal := false
	for i := basePrefixLen; i < len(component); i++ {
		if component[i] >= 0x80 {
			return Neutral
		}
		input := component[i]
		if !isCharOfType(input, base) {
			if isCharOfType(input, charDec) {
				mayBeBrokenOctal = true
			} else {
				return Neutral
			}
		}
		if destI < maxComponentLen {
			buf[destI] = input
			destI++
		}
	}
	if mayBeBrokenOctal {
		return Broken
	}
	num := stringToUint64WithBase(string(buf[:destI]), baseForType(base))
	if num > 0xffffffff {
		return Broken
	}
	*number = uint32(num)
	return IPv4
}

func IPv4AddressToNumber(hostView string, address []byte, numIPv4Components *int) HostFamily {
	hostView = strings.TrimSuffix(hostView, ".")
	if hostView == "" {
		return Neutral
	}
	var componentValues [4]uint32
	existingComponents := 0
	currentComponentEnd := len(hostView)
	currentPosition := currentComponentEnd
	for {
		if currentPosition != 0 && hostView[currentPosition-1] != '.' {
			currentPosition--
			continue
		}
		f := ipv4ComponentToNumber(hostView[currentPosition:currentComponentEnd], &componentValues[existingComponents])
		if f == Neutral && existingComponents == 0 {
			return Neutral
		}
		if f != IPv4 {
			return Broken
		}
		existingComponents++
		if currentPosition == 0 {
			break
		}
		if existingComponents == 4 {
			return Broken
		}
		currentComponentEnd = currentPosition - 1
		currentPosition--
	}
	for i := existingComponents - 1; i > 0; i-- {
		if componentValues[i] > 255 {
			return Broken
		}
		address[existingComponents-i-1] = byte(componentValues[i])
	}
	lastValue := componentValues[0]
	for i := 4; i >= existingComponents; i-- {
		address[i-1] = byte(lastValue)
		lastValue >>= 8
	}
	if lastValue != 0 {
		return Broken
	}
	*numIPv4Components = existingComponents
	return IPv4
}

type ipv6Parsed struct {
	hexComponents      [8]Component
	numHexComponents   uint8
	indexOfContraction int
	ipv4Component      Component
}

func (parsed *ipv6Parsed) reset() {
	parsed.numHexComponents = 0
	parsed.indexOfContraction = -1
	parsed.ipv4Component.reset()
}

func doParseIPv6(host string, parsed *ipv6Parsed) bool {
	parsed.reset()
	if host == "" {
		return false
	}
	curComponentBegin := 0
	for i := 0; i <= len(host); i++ {
		isColon := i < len(host) && host[i] == ':'
		isContraction := isColon && i+1 < len(host) && host[i+1] == ':'
		if isColon || i == len(host) {
			componentLen := i - curComponentBegin
			if componentLen > 4 {
				return false
			}
			if componentLen == 0 {
				if !((isContraction && i == 0) ||
					(i == len(host) && parsed.indexOfContraction == int(parsed.numHexComponents))) {
					return false
				}
			}
			if componentLen > 0 {
				if parsed.numHexComponents >= 8 {
					return false
				}
				parsed.hexComponents[parsed.numHexComponents] = Component{curComponentBegin, componentLen}
				parsed.numHexComponents++
			}
		}
		if i == len(host) {
			break
		}
		if isContraction {
			if parsed.indexOfContraction != -1 {
				return false
			}
			parsed.indexOfContraction = int(parsed.numHexComponents)
			i++
		}
		if isColon {
			curComponentBegin = i + 1
		} else {
			ch := host[i]
			if ch >= 0x80 {
				return false
			}
			if !isHexChar(ch) {
				if isIPv4Char(ch) {
					parsed.ipv4Component = makeRange(curComponentBegin, len(host))
					break
				}
				return false
			}
		}
	}
	return true
}

func checkIPv6ComponentsSize(parsed *ipv6Parsed) (int, bool) {
	numBytesWithoutContraction := int(parsed.numHexComponents) * 2
	if parsed.ipv4Component.IsValid() {
		numBytesWithoutContraction += 4
	}
	numBytesOfContraction := 0
	if parsed.indexOfContraction != -1 {
		numBytesOfContraction = 16 - numBytesWithoutContraction
		if numBytesOfContraction < 2 {
			numBytesOfContraction = 2
		}
	}
	if numBytesWithoutContraction+numBytesOfContraction != 16 {
		return 0, false
	}
	return numBytesOfContraction, true
}

func ipv6HexComponentToNumber(component string) uint16 {
	return uint16(stringToUint64WithBase(component, 16))
}

func IPv6AddressToNumber(hostView string, address []byte) bool {
	if len(hostView) < 2 || hostView[0] != '[' || hostView[len(hostView)-1] != ']' {
		return false
	}
	var parsed ipv6Parsed
	trimmed := hostView[1 : len(hostView)-1]
	if !doParseIPv6(trimmed, &parsed) {
		return false
	}
	numBytesOfContraction, ok := checkIPv6ComponentsSize(&parsed)
	if !ok {
		return false
	}
	curIndexInAddress := 0
	for i := uint8(0); i <= parsed.numHexComponents; i++ {
		if int(i) == parsed.indexOfContraction {
			for j := 0; j < numBytesOfContraction; j++ {
				address[curIndexInAddress] = 0
				curIndexInAddress++
			}
		}
		if i != parsed.numHexComponents {
			number := ipv6HexComponentToNumber(parsed.hexComponents[i].AsViewOn(trimmed))
			address[curIndexInAddress] = byte(number >> 8)
			address[curIndexInAddress+1] = byte(number)
			curIndexInAddress += 2
		}
	}
	if parsed.ipv4Component.IsValid() {
		var numIPv4Components int
		trailingDot := parsed.ipv4Component.IsNonempty() && trimmed[parsed.ipv4Component.End()-1] == '.'
		if IPv4AddressToNumber(parsed.ipv4Component.AsViewOn(trimmed), address[curIndexInAddress:], &numIPv4Components) != IPv4 {
			return false
		}
		if numIPv4Components != 4 || trailingDot {
			return false
		}
	}
	return true
}

func doCanonicalizeIPv4Address(hostView string, output *CanonOutput, hostInfo *CanonHostInfo) bool {
	hostInfo.Family = IPv4AddressToNumber(hostView, hostInfo.address[:], &hostInfo.numIPv4Components)
	switch hostInfo.Family {
	case IPv4:
		hostInfo.OutHost.Begin = len(*output)
		appendIPv4Address(hostInfo.address[:], output)
		hostInfo.OutHost.Len = len(*output) - hostInfo.OutHost.Begin
		return true
	case Broken:
		return true
	default:
		return false
	}
}

func chooseIPv6ContractionRange(address []byte, contractionRange *Component) {
	maxRange := Component{Len: -1}
	curRange := Component{Len: -1}
	for i := 0; i < 16; i += 2 {
		isZero := address[i] == 0 && address[i+1] == 0
		if isZero {
			if !curRange.IsValid() {
				curRange = Component{i, 0}
			}
			curRange.Len += 2
		}
		if !isZero || i == 14 {
			if curRange.Len > 2 && curRange.Len > maxRange.Len {
				maxRange = curRange
			}
			curRange.reset()
		}
	}
	*contractionRange = maxRange
}

func doCanonicalizeIPv6Address(hostView string, output *CanonOutput, hostInfo *CanonHostInfo) bool {
	if !IPv6AddressToNumber(hostView, hostInfo.address[:]) {
		for i := 0; i < len(hostView); i++ {
			switch hostView[i] {
			case '[', ']', ':':
				hostInfo.Family = Broken
				return true
			}
		}
		hostInfo.Family = Neutral
		return false
	}
	hostInfo.OutHost.Begin = len(*output)
	output.pushBack('[')
	appendIPv6Address(hostInfo.address[:], output)
	output.pushBack(']')
	hostInfo.OutHost.Len = len(*output) - hostInfo.OutHost.Begin
	hostInfo.Family = IPv6
	return true
}

func appendIPv4Address(address []byte, output *CanonOutput) {
	for i := 0; i < 4; i++ {
		*output = strconv.AppendUint(*output, uint64(address[i]), 10)
		if i != 3 {
			output.pushBack('.')
		}
	}
}

func appendIPv6Address(address []byte, output *CanonOutput) {
	var contractionRange Component
	chooseIPv6ContractionRange(address, &contractionRange)
	for i := 0; i <= 14; {
		if i == contractionRange.Begin && contractionRange.Len > 0 {
			if i == 0 {
				output.pushBack(':')
			}
			output.pushBack(':')
			i = contractionRange.End()
		} else {
			x := int(address[i])<<8 | int(address[i+1])
			i += 2
			*output = strconv.AppendUint(*output, uint64(x), 16)
			if i < 16 {
				output.pushBack(':')
			}
		}
	}
}

func canonicalizeIPAddress(hostView string, output *CanonOutput, hostInfo *CanonHostInfo) {
	if doCanonicalizeIPv4Address(hostView, output, hostInfo) {
		return
	}
	if doCanonicalizeIPv6Address(hostView, output, hostInfo) {
		return
	}
}
