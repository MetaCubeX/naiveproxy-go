// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/quic_header_list.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

import "github.com/metacubex/naiveproxy-go/internal/quiche/common"

// QuicHeaderList is kept here with its QPACK producer to avoid a package
// cycle with quiche/quic/core/http, which consumes the completed list.
type QuicHeaderList struct {
	Headers                                        common.Headers
	UncompressedHeaderBytes, CompressedHeaderBytes uint64
}

func (l *QuicHeaderList) OnHeader(name, value string) {
	l.Headers = append(l.Headers, common.Header{Name: name, Value: value})
}

func (l *QuicHeaderList) OnHeaderBlockEnd(uncompressedHeaderBytes, compressedHeaderBytes uint64) {
	l.UncompressedHeaderBytes = uncompressedHeaderBytes
	l.CompressedHeaderBytes = compressedHeaderBytes
}

func (l *QuicHeaderList) Clear() {
	l.Headers = nil
	l.UncompressedHeaderBytes = 0
	l.CompressedHeaderBytes = 0
}
