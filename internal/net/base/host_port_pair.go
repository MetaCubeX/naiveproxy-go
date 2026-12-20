// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/host_port_pair.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

import (
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// Host is the unbracketed name supplied by the application.
type HostPortPair struct {
	Port uint16
	Host string
}

func HostPortPairFromURL(inputURL url.GURL) HostPortPair {
	return HostPortPair{Host: inputURL.HostNoBracketsPiece(), Port: uint16(inputURL.EffectiveIntPort())}
}

func HostPortPairFromSchemeHostPort(schemeHostPort url.SchemeHostPort) HostPortPair {
	host := schemeHostPort.Host
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	return HostPortPair{Host: host, Port: schemeHostPort.Port}
}

func (p HostPortPair) ToString() string {
	ret := p.HostForURL()
	ret += ":"
	ret += base.NumberToString(int(p.Port))
	return ret
}

func (p HostPortPair) HostForURL() string {
	// CanonicalizeHost handles invalid bytes. No diagnostic logging here.
	if strings.IndexByte(p.Host, ':') >= 0 {
		return "[" + p.Host + "]"
	}
	return p.Host
}
