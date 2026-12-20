// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/value_splitting_header_list.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

import (
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

type CookieCrumbling int32

const (
	CookieCrumblingEnabled CookieCrumbling = iota
	CookieCrumblingDisabled
)

const (
	cookieKey                         = "cookie"
	cookieSeparator                   = ';'
	optionalSpaceAfterCookieSeparator = ' '
	nonCookieSeparator                = '\x00'
)

type valueSplittingHeaderList struct {
	headerList      *common.HttpHeaderBlock
	cookieCrumbling CookieCrumbling
}

type valueSplittingHeaderListIterator struct {
	headerList           *common.HttpHeaderBlock
	headerListIterator   common.HeaderBlockIterator
	cookieCrumbling      CookieCrumbling
	valueStart, valueEnd int
	headerField          common.Header
}

func newValueSplittingHeaderListIterator(headerList *common.HttpHeaderBlock, headerListIterator common.HeaderBlockIterator, cookieCrumbling CookieCrumbling) valueSplittingHeaderListIterator {
	it := valueSplittingHeaderListIterator{
		headerList:         headerList,
		headerListIterator: headerListIterator,
		cookieCrumbling:    cookieCrumbling,
	}
	it.updateHeaderField()
	return it
}

func (it *valueSplittingHeaderListIterator) equal(other valueSplittingHeaderListIterator) bool {
	return it.headerListIterator == other.headerListIterator && it.valueStart == other.valueStart
}

func (it *valueSplittingHeaderListIterator) next() {
	if it.valueEnd == -1 {
		it.headerListIterator.Next()
		it.valueStart = 0
	} else {
		it.valueStart = it.valueEnd + 1
	}
	it.updateHeaderField()
}

func (it *valueSplittingHeaderListIterator) updateHeaderField() {
	if it.headerListIterator == it.headerList.End() {
		return
	}
	header := it.headerListIterator.Header()
	name := header.Name
	originalValue := header.Value
	if name == cookieKey {
		if it.cookieCrumbling == CookieCrumblingEnabled {
			it.valueEnd = strings.IndexByte(originalValue[it.valueStart:], cookieSeparator)
		} else {
			it.valueEnd = -1
		}
	} else {
		it.valueEnd = strings.IndexByte(originalValue[it.valueStart:], nonCookieSeparator)
	}
	value := originalValue[it.valueStart:]
	if it.valueEnd != -1 {
		it.valueEnd += it.valueStart
		value = originalValue[it.valueStart:it.valueEnd]
	}
	it.headerField = common.Header{Name: name, Value: value}

	if name == cookieKey && it.valueEnd != -1 && it.valueEnd+1 < len(originalValue) {
		if originalValue[it.valueEnd+1] == optionalSpaceAfterCookieSeparator {
			it.valueEnd++
		}
	}
}

func newValueSplittingHeaderList(headerList *common.HttpHeaderBlock, cookieCrumbling CookieCrumbling) valueSplittingHeaderList {
	return valueSplittingHeaderList{headerList, cookieCrumbling}
}

func (h valueSplittingHeaderList) begin() valueSplittingHeaderListIterator {
	return newValueSplittingHeaderListIterator(h.headerList, h.headerList.Begin(), h.cookieCrumbling)
}

func (h valueSplittingHeaderList) end() valueSplittingHeaderListIterator {
	return newValueSplittingHeaderListIterator(h.headerList, h.headerList.End(), h.cookieCrumbling)
}
