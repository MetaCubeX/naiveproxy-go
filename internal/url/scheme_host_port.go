// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/scheme_host_port.cc in NaiveProxy v154.0.8037.49-5.

package url

import (
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
)

// SchemeHostPort.Host is canonical, with brackets around IPv6 addresses.
type SchemeHostPort struct {
	Port         uint16
	Scheme, Host string
}

type ConstructPolicy uint8

const (
	CheckCanonicalization ConstructPolicy = iota
	AlreadyCanonicalized
)

func isCanonicalHost(host string, isFileScheme bool) bool {
	var canonHost string
	rawHostComponent := Component{0, len(host)}
	var canonHostOutput CanonOutput
	var hostInfo CanonHostInfo
	if isFileScheme {
		canonicalizeFileHostVerbose(host, rawHostComponent, &canonHostOutput, &hostInfo)
	} else {
		CanonicalizeSpecialHostVerbose(host, rawHostComponent, &canonHostOutput, &hostInfo)
	}
	if hostInfo.OutHost.IsNonempty() && hostInfo.Family != Broken {
		canonHost = string(canonHostOutput)
	} else {
		canonHost = ""
	}
	return host == canonHost
}

func isValidInput(scheme, host string, port uint16, policy ConstructPolicy) bool {
	if scheme == "" {
		return false
	}
	switch scheme {
	case "about", "javascript", "data":
		return false
	}
	schemeType, isStandard := getStandardSchemeType(&scheme)
	if !isStandard {
		// The only local scheme is file, already standard. Naive does
		// not enable custom schemes for Android WebView.
		return false
	}
	switch schemeType {
	case schemeWithHostAndPort, schemeWithHostPortAndUserInformation:
		if host == "" {
			return false
		}
		if policy == CheckCanonicalization && !isCanonicalHost(host, scheme == "file") {
			return false
		}
		return true
	case schemeWithHost:
		if port != 0 {
			return false
		}
		if policy == CheckCanonicalization && !isCanonicalHost(host, scheme == "file") {
			return false
		}
		return true
	case schemeWithoutAuthority:
		return false
	}
	return false
}

func NewSchemeHostPortWithPolicy(scheme, host string, port uint16, policy ConstructPolicy) SchemeHostPort {
	if !isValidInput(scheme, host, port, policy) {
		return SchemeHostPort{}
	}
	return SchemeHostPort{Scheme: scheme, Host: host, Port: port}
}

func NewSchemeHostPort(scheme, host string, port uint16) SchemeHostPort {
	return NewSchemeHostPortWithPolicy(scheme, host, port, CheckCanonicalization)
}

func SchemeHostPortFromURL(url GURL) SchemeHostPort {
	if !url.IsValid() {
		return SchemeHostPort{}
	}
	scheme, host := url.Scheme(), url.Host()
	port := url.EffectiveIntPort()
	if port == PortUnspecified {
		port = 0
	}
	if !isValidInput(scheme, host, uint16(port), AlreadyCanonicalized) {
		return SchemeHostPort{}
	}
	return SchemeHostPort{Scheme: strings.Clone(scheme), Host: strings.Clone(host), Port: uint16(port)}
}

func (p SchemeHostPort) IsValid() bool { return p.Scheme != "" }

// The default comparison in url/scheme_host_port.h follows field order.
func (p SchemeHostPort) Less(other SchemeHostPort) bool {
	if p.Port != other.Port {
		return p.Port < other.Port
	}
	if p.Scheme != other.Scheme {
		return p.Scheme < other.Scheme
	}
	return p.Host < other.Host
}

func (p SchemeHostPort) Serialize() string {
	parsed := newParsedURL()
	return p.serializeInternal(&parsed)
}

func (p SchemeHostPort) serializeInternal(parsed *Parsed) string {
	if !p.IsValid() {
		return ""
	}
	result := make([]byte, 0, len(p.Scheme)+len(p.Host)+4)
	if p.Scheme != "" {
		parsed.scheme = Component{0, len(p.Scheme)}
		result = append(result, p.Scheme...)
	}
	result = append(result, "://"...)
	if p.Host != "" {
		parsed.host = Component{len(result), len(p.Host)}
		result = append(result, p.Host...)
	}
	defaultPort := DefaultPortForScheme(p.Scheme)
	if defaultPort == PortUnspecified {
		return string(result)
	}
	if int(p.Port) != defaultPort {
		result = append(result, ':')
		port := base.NumberToString(int(p.Port))
		parsed.port = Component{len(result), len(port)}
		result = append(result, port...)
	}
	return string(result)
}
