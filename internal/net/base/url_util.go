// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/url_util.cc (ASCII hosts used by the outbound) in NaiveProxy v154.0.8037.49-5.

package base

import (
	"strconv"
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func isHostCharAlphanumeric(c byte) bool { return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' }

func unescapeIdentityString(escapedText string) []uint16 {
	if unescapedText, ok := base.UnescapeBinaryURLComponentSafe(escapedText); ok {
		var result []uint16
		if base.UTF8ToUTF16Into(unescapedText, &result) {
			return result
		}
	}
	return base.UTF8ToUTF16(escapedText)
}

func GetHostAndPort(u url.GURL) string {
	return u.Host() + ":" + strconv.Itoa(u.EffectiveIntPort())
}

func GetHostAndOptionalPort(u url.GURL) string {
	if u.HasPort() {
		return u.Host() + ":" + u.Port()
	}
	return u.Host()
}

func canonicalizeHost(host string, hostInfo *url.CanonHostInfo) string {
	rawHostComponent := url.Component{Len: len(host)}
	const cxxMaxStringBufferSizeWithoutMalloc = 22
	var buf [cxxMaxStringBufferSizeWithoutMalloc]byte
	canonHostOutput := url.CanonOutput(buf[:0])
	url.CanonicalizeSpecialHostVerbose(host, rawHostComponent, &canonHostOutput, hostInfo)
	if hostInfo.OutHost.IsNonempty() && hostInfo.Family != url.Broken {
		return string(canonHostOutput)
	}
	return ""
}

// CanonicalizeHostSupportsBareIPV6 accepts an unbracketed IP literal.
func CanonicalizeHostSupportsBareIPV6(host string) (string, url.CanonHostInfo) {
	hostOrIP := host
	if strings.IndexByte(host, ':') >= 0 {
		hostOrIP = "[" + host + "]"
	}
	return CanonicalizeHost(hostOrIP)
}

func CanonicalizeHost(host string) (string, url.CanonHostInfo) {
	var hostInfo url.CanonHostInfo
	canonHost := canonicalizeHost(host, &hostInfo)
	return canonHost, hostInfo
}

func IsCanonicalizedHostCompliant(host string) bool {
	if len(host) == 0 || len(host) > 254 || len(host) == 254 && host[253] != '.' {
		return false
	}
	inComponent, mostRecentComponentStartedAlphanumeric := false, false
	labelSize := 0
	for i := 0; i < len(host); i++ {
		c := host[i]
		labelSize++
		if !inComponent {
			mostRecentComponentStartedAlphanumeric = isHostCharAlphanumeric(c)
			if !mostRecentComponentStartedAlphanumeric && c != '-' && c != '_' {
				return false
			}
			inComponent = true
		} else if c == '.' {
			inComponent = false
			if labelSize > 64 || labelSize == 1 {
				return false
			}
			labelSize = 0
		} else if !isHostCharAlphanumeric(c) && c != '-' && c != '_' {
			return false
		}
	}
	if labelSize > 63 {
		return false
	}
	return mostRecentComponentStartedAlphanumeric
}

func IsHostnameNonUnique(hostname string) bool {
	hostOrIP := hostname
	if strings.IndexByte(hostname, ':') >= 0 {
		hostOrIP = "[" + hostname + "]"
	}
	canonicalName, hostInfo := CanonicalizeHost(hostOrIP)
	if canonicalName == "" {
		return false
	}
	if hostInfo.IsIPAddress() {
		// AssignFromIPLiteral takes the original bytes, bounded by out_host.len.
		end := hostInfo.OutHost.End()
		if end > len(hostname) {
			end = len(hostname)
		}
		hostAddr, ok := AssignFromIPLiteral(hostname[hostInfo.OutHost.Begin:end])
		if !ok {
			return false
		}
		switch hostInfo.Family {
		case url.IPv4, url.IPv6:
			return !isPubliclyRoutable(hostAddr)
		case url.Neutral, url.Broken:
			return false
		}
	}
	return !HostHasRegistryControlledDomain(canonicalName, false, false) &&
		!hostIsRegistryIdentifier(canonicalName, false)
}

func GetIdentityFromURL(inputURL url.GURL) (username, password []uint16) {
	username = unescapeIdentityString(inputURL.Username())
	password = unescapeIdentityString(inputURL.Password())
	return username, password
}
