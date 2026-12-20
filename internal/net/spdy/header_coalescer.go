// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/header_coalescer.{h,cc} in NaiveProxy v154.0.8037.49-5.

package spdy

import (
	"github.com/metacubex/naiveproxy-go/internal/net/http/httputil"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

func containsUppercaseASCII(str string) bool {
	for i := 0; i < len(str); i++ {
		if str[i] >= 'A' && str[i] <= 'Z' {
			return true
		}
	}
	return false
}

type HeaderCoalescer struct {
	headers                      common.HttpHeaderBlock
	headerListSize               uint
	errorSeen, regularHeaderSeen bool
	maxHeaderListSize            uint32
}

func NewHeaderCoalescer(maxHeaderListSize uint32) *HeaderCoalescer {
	return &HeaderCoalescer{maxHeaderListSize: maxHeaderListSize}
}

func (c *HeaderCoalescer) OnHeaderBlockStart() {}

func (c *HeaderCoalescer) OnHeader(key, value string) {
	if c.errorSeen {
		return
	}
	if !c.addHeader(key, value) {
		c.errorSeen = true
	}
}

func (c *HeaderCoalescer) OnHeaderBlockEnd(uint64, uint64) {}
func (c *HeaderCoalescer) ErrorSeen() bool                 { return c.errorSeen }

func (c *HeaderCoalescer) ReleaseHeaders() *common.HttpHeaderBlock {
	h := c.headers
	c.headers.Clear()
	return &h
}

func (c *HeaderCoalescer) addHeader(key, value string) bool {
	if len(key) == 0 {
		return false
	}
	keyName := key
	if key[0] == ':' {
		if c.regularHeaderSeen {
			return false
		}
		keyName = key[1:]
	} else if !c.regularHeaderSeen {
		c.regularHeaderSeen = true
	}
	if !httputil.IsValidHeaderName(keyName) {
		return false
	}
	if containsUppercaseASCII(keyName) {
		return false
	}
	c.headerListSize += uint(len(key)) + uint(len(value)) + 32
	if c.headerListSize > uint(c.maxHeaderListSize) {
		return false
	}
	for i := 0; i < len(value); i++ {
		ch := value[i]
		if ch < '\t' || ('\t' < ch && ch < 0x20) || ch == 0x7f {
			return false
		}
	}
	c.headers.AppendValueOrAddHeader(key, value)
	return true
}
