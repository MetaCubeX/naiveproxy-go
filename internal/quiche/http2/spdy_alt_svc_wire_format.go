// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/core/spdy_alt_svc_wire_format.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"strconv"
	"strings"
)

func parsePositiveIntegerImpl[T uint16 | uint32](data string) (T, bool) {
	var value T
	c := 0
	for ; c != len(data) && data[c] >= '0' && data[c] <= '9'; c++ {
		if value > ^T(0)/10 {
			return value, false
		}
		value *= 10
		if value > ^T(0)-T(data[c]-'0') {
			return value, false
		}
		value += T(data[c] - '0')
	}
	return value, c == len(data) && value > 0
}

type AlternativeService struct {
	ProtocolID, Host string
	Port             uint16
	MaxAgeSeconds    uint32
	Version          []uint32
}

// ParseAltSvcHeaderFieldValue preserves preceding complete entries on
// a subsequent parse error, as in the C++ output vector. OnAltSvcEnd
// only passes that vector to the visitor if the whole field is valid.
func ParseAltSvcHeaderFieldValue(value string) ([]AlternativeService, bool) {
	if value == "" {
		return nil, false
	}
	var altSvcVector []AlternativeService
	if value == "clear" {
		return altSvcVector, true
	}

	c := 0
	for c != len(value) {
		percentEncodedProtocolIDEnd := findByte(value, c, '=')
		if percentEncodedProtocolIDEnd == c {
			return altSvcVector, false
		}
		protocolID, ok := percentDecode(value[c:percentEncodedProtocolIDEnd])
		if !ok {
			return altSvcVector, false
		}
		isIETFFormatQUIC := protocolID == "hq"
		c = percentEncodedProtocolIDEnd
		if c == len(value) {
			return altSvcVector, false
		}
		c++
		if c == len(value) || value[c] != '"' {
			return altSvcVector, false
		}
		c++
		altAuthorityBegin := c
		for ; c != len(value) && value[c] != '"'; c++ {
			if value[c] != '\\' {
				continue
			}
			c++
			if c == len(value) {
				return altSvcVector, false
			}
		}
		if c == altAuthorityBegin || c == len(value) {
			return altSvcVector, false
		}
		host, port, ok := parseAltAuthority(value[altAuthorityBegin:c])
		if !ok {
			return altSvcVector, false
		}
		c++

		maxAgeSeconds := uint32(86400)
		var version []uint32
		parametersEnd := findByte(value, c, ',')
		for c != parametersEnd {
			skipWhiteSpace(value, &c, parametersEnd)
			if c == parametersEnd {
				break
			}
			if value[c] != ';' {
				return altSvcVector, false
			}
			c++
			skipWhiteSpace(value, &c, parametersEnd)
			if c == parametersEnd {
				break
			}

			var parameterName strings.Builder
			for ; c != parametersEnd && value[c] != '=' && value[c] != ' ' && value[c] != '\t'; c++ {
				ch := value[c]
				if ch >= 'A' && ch <= 'Z' {
					ch += 'a' - 'A'
				}
				parameterName.WriteByte(ch)
			}
			skipWhiteSpace(value, &c, parametersEnd)
			if c == parametersEnd || value[c] != '=' {
				return altSvcVector, false
			}
			c++
			skipWhiteSpace(value, &c, parametersEnd)
			parameterValueBegin := c
			for ; c != parametersEnd && value[c] != ';' && value[c] != ' ' && value[c] != '\t'; c++ {
			}
			if c == parameterValueBegin {
				return altSvcVector, false
			}

			if parameterName.String() == "ma" {
				maxAgeSeconds, ok = parsePositiveInteger32(value[parameterValueBegin:c])
				if !ok {
					return altSvcVector, false
				}
			} else if !isIETFFormatQUIC && parameterName.String() == "v" {
				if value[parameterValueBegin] != '"' {
					return altSvcVector, false
				}
				c = findByte(value, parameterValueBegin+1, '"')
				if c == len(value) {
					return altSvcVector, false
				}
				c++
				parametersEnd = findByte(value, c, ',')
				vBegin := parameterValueBegin + 1
				for vBegin < c {
					vEnd := vBegin
					for vEnd < c-1 && value[vEnd] != ',' {
						vEnd++
					}
					v, ok := parsePositiveInteger16(value[vBegin:vEnd])
					if !ok {
						return altSvcVector, false
					}
					version = append(version, uint32(v))
					vBegin = vEnd + 1
					if vBegin == c-1 {
						return altSvcVector, false
					}
				}
			} else if isIETFFormatQUIC && parameterName.String() == "quic" {
				if value[parameterValueBegin] == '0' {
					return altSvcVector, false
				}
				quicVersion, ok := hexDecodeToUInt32(value[parameterValueBegin:c])
				if !ok || quicVersion == 0 {
					return altSvcVector, false
				}
				version = append(version, quicVersion)
			}
		}

		altSvcVector = append(altSvcVector, AlternativeService{protocolID, host, port, maxAgeSeconds, version})
		for ; c != len(value) && (value[c] == ' ' || value[c] == '\t' || value[c] == ','); c++ {
		}
	}
	return altSvcVector, true
}

func SerializeAltSvcHeaderFieldValue(altSvcVector []AlternativeService) string {
	if len(altSvcVector) == 0 {
		return "clear"
	}
	const nibbleToHex = "0123456789ABCDEF"
	var value strings.Builder
	for _, altSvc := range altSvcVector {
		if value.Len() != 0 {
			value.WriteByte(',')
		}
		isIETFFormatQUIC := altSvc.ProtocolID == "hq"
		for i := 0; i < len(altSvc.ProtocolID); i++ {
			c := altSvc.ProtocolID[i]
			if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
				value.WriteByte(c)
				continue
			}
			switch c {
			case '!', '#', '$', '&', '\'', '*', '+', '-', '.', '^', '_', '\x60', '|', '~':
				value.WriteByte(c)
			default:
				value.WriteByte('%')
				value.WriteByte(nibbleToHex[c>>4])
				value.WriteByte(nibbleToHex[c&0x0f])
			}
		}
		value.WriteString("=\"")
		for i := 0; i < len(altSvc.Host); i++ {
			if altSvc.Host[i] == '"' || altSvc.Host[i] == '\\' {
				value.WriteByte('\\')
			}
			value.WriteByte(altSvc.Host[i])
		}
		value.WriteByte(':')
		value.WriteString(strconv.Itoa(int(altSvc.Port)))
		value.WriteByte('"')
		if altSvc.MaxAgeSeconds != 86400 {
			value.WriteString("; ma=")
			value.WriteString(strconv.FormatUint(uint64(altSvc.MaxAgeSeconds), 10))
		}
		if len(altSvc.Version) > 0 {
			if isIETFFormatQUIC {
				for _, version := range altSvc.Version {
					value.WriteString("; quic=")
					value.WriteString(strconv.FormatUint(uint64(version), 16))
				}
			} else {
				value.WriteString("; v=\"")
				for i, version := range altSvc.Version {
					if i != 0 {
						value.WriteByte(',')
					}
					value.WriteString(strconv.FormatUint(uint64(version), 10))
				}
				value.WriteByte('"')
			}
		}
	}
	return value.String()
}

func findByte(data string, c int, target byte) int {
	offset := strings.IndexByte(data[c:], target)
	if offset < 0 {
		return len(data)
	}
	return c + offset
}

func skipWhiteSpace(data string, c *int, end int) {
	for ; *c != end && (data[*c] == ' ' || data[*c] == '\t'); (*c)++ {
	}
}

func percentDecode(data string) (string, bool) {
	var output strings.Builder
	for c := 0; c != len(data); c++ {
		if data[c] != '%' {
			output.WriteByte(data[c])
			continue
		}
		c++
		if c == len(data) || !isHexDigit(data[c]) {
			return output.String(), false
		}
		decoded := hexDigitToInt(data[c]) << 4
		c++
		if c == len(data) || !isHexDigit(data[c]) {
			return output.String(), false
		}
		decoded += hexDigitToInt(data[c])
		output.WriteByte(decoded)
	}
	return output.String(), true
}

func parseAltAuthority(data string) (string, uint16, bool) {
	if len(data) == 0 {
		return "", 0, false
	}
	c := 0
	var host strings.Builder
	if data[0] == '[' {
		for ; c < len(data) && data[c] != ']'; c++ {
			if data[c] == '"' {
				return host.String(), 0, false
			}
			host.WriteByte(data[c])
		}
		if c == len(data) {
			return host.String(), 0, false
		}
		host.WriteByte(data[c])
		c++
	} else {
		for ; c < len(data) && data[c] != ':'; c++ {
			if data[c] == '"' {
				return host.String(), 0, false
			}
			if data[c] == '\\' {
				c++
				if c == len(data) {
					return host.String(), 0, false
				}
			}
			host.WriteByte(data[c])
		}
	}
	if c == len(data) || data[c] != ':' {
		return host.String(), 0, false
	}
	c++
	port, ok := parsePositiveInteger16(data[c:])
	return host.String(), port, ok
}

func parsePositiveInteger16(data string) (uint16, bool) {
	return parsePositiveIntegerImpl[uint16](data)
}

func parsePositiveInteger32(data string) (uint32, bool) {
	return parsePositiveIntegerImpl[uint32](data)
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f'
}

func hexDigitToInt(c byte) byte {
	if c >= '0' && c <= '9' {
		return c - '0'
	}
	if c >= 'A' && c <= 'F' {
		return c - 'A' + 10
	}
	if c >= 'a' && c <= 'f' {
		return c - 'a' + 10
	}
	return 0
}

func hexDecodeToUInt32(data string) (uint32, bool) {
	if len(data) == 0 || len(data) > 8 {
		return 0, false
	}
	var value uint32
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !isHexDigit(c) {
			return value, false
		}
		value <<= 4
		value += uint32(hexDigitToInt(c))
	}
	return value, true
}
