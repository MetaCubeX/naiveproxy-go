// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/ip_address.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

import (
	"bytes"
	"strings"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

var ipv4MappedPrefix = [...]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}

func parseIPLiteralToBytes(ipLiteral string) ([]byte, bool) {
	if strings.IndexByte(ipLiteral, ':') >= 0 {
		hostWithBrackets := "[" + ipLiteral + "]"
		address := make([]byte, 16)
		return address, url.IPv6AddressToNumber(hostWithBrackets, address)
	}
	address := make([]byte, 4)
	var numComponents int
	family := url.IPv4AddressToNumber(ipLiteral, address, &numComponents)
	return address, family == url.IPv4
}

// AssignFromIPLiteral accepts bare IPv6 literals, as supplied to net::IPAddress.
func AssignFromIPLiteral(literal string) ([]byte, bool) {
	address, success := parseIPLiteralToBytes(literal)
	if !success {
		address = nil
	}
	return address, success
}

func ipAddressPrefixCheck(ipAddress, ipPrefix []byte, prefixLengthInBits int) bool {
	numEntireBytesInPrefix := prefixLengthInBits / 8
	if !bytes.Equal(ipAddress[:numEntireBytesInPrefix], ipPrefix[:numEntireBytesInPrefix]) {
		return false
	}
	remainingBits := prefixLengthInBits % 8
	if remainingBits != 0 {
		mask := byte(0xff << (8 - remainingBits))
		i := numEntireBytesInPrefix
		if ipAddress[i]&mask != ipPrefix[i]&mask {
			return false
		}
	}
	return true
}

func isPubliclyRoutableIPv4(ipAddress []byte) bool {
	reservedIPv4Ranges := [...]struct {
		address            [4]byte
		prefixLengthInBits int
	}{
		{[4]byte{0, 0, 0, 0}, 8},
		{[4]byte{10, 0, 0, 0}, 8},
		{[4]byte{100, 64, 0, 0}, 10},
		{[4]byte{127, 0, 0, 0}, 8},
		{[4]byte{169, 254, 0, 0}, 16},
		{[4]byte{172, 16, 0, 0}, 12},
		{[4]byte{192, 0, 0, 0}, 24},
		{[4]byte{192, 0, 2, 0}, 24},
		{[4]byte{192, 88, 99, 0}, 24},
		{[4]byte{192, 168, 0, 0}, 16},
		{[4]byte{198, 18, 0, 0}, 15},
		{[4]byte{198, 51, 100, 0}, 24},
		{[4]byte{203, 0, 113, 0}, 24},
		{[4]byte{224, 0, 0, 0}, 3},
	}
	for _, r := range reservedIPv4Ranges {
		if ipAddressPrefixCheck(ipAddress, r.address[:], r.prefixLengthInBits) {
			return false
		}
	}
	return true
}

func isPubliclyRoutableIPv6(ipAddress []byte) bool {
	publicIPv6Ranges := [...]struct {
		addressPrefix      [2]byte
		prefixLengthInBits int
	}{
		{[2]byte{0x20, 0}, 3},
		{[2]byte{0xff, 0}, 8},
	}
	for _, r := range publicIPv6Ranges {
		if ipAddressPrefixCheck(ipAddress, r.addressPrefix[:], r.prefixLengthInBits) {
			return true
		}
	}
	if isIPv4MappedIPv6(ipAddress) {
		ipv4 := convertIPv4MappedIPv6ToIPv4(ipAddress)
		return isPubliclyRoutableIPv4(ipv4)
	}
	return false
}

func isPubliclyRoutable(ipAddress []byte) bool {
	if len(ipAddress) == 4 {
		return isPubliclyRoutableIPv4(ipAddress)
	} else if len(ipAddress) == 16 {
		return isPubliclyRoutableIPv6(ipAddress)
	}
	return true
}

func isIPv4MappedIPv6(address []byte) bool {
	return len(address) == 16 && bytes.HasPrefix(address, ipv4MappedPrefix[:])
}

func convertIPv4MappedIPv6ToIPv4(address []byte) []byte {
	chromium.Check(isIPv4MappedIPv6(address), "expected IPv4-mapped IPv6 address")
	return address[len(ipv4MappedPrefix):]
}
