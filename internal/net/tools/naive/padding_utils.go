// Copyright 2020 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/tools/naive/padding_utils.cc in NaiveProxy v154.0.8037.49-5.

package naive

import (
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/hpack"
)

var (
	nonindexCodesInitialized sync.Once
	nonindexCodes            [17]byte
)

func initializeNonindexCodes() {
	// Separate clients can create their delegates concurrently.
	nonindexCodesInitialized.Do(func() {
		i := 0
		for _, symbol := range hpack.HpackHuffmanCodeVector() {
			if symbol.ID >= 0x20 && symbol.ID <= 0x7f && symbol.Length >= 8 {
				if i >= len(nonindexCodes) {
					break
				}
				nonindexCodes[i] = byte(symbol.ID)
				i++
			}
		}
		base.Check(i == len(nonindexCodes), "missing HPACK nonindex codes")
	})
}

func fillNonindexHeaderValue(uniqueBits uint64, span []byte) {
	first := minInt(len(span), 16)
	for i := 0; i < first; i++ {
		span[i] = nonindexCodes[uniqueBits&0b1111]
		uniqueBits >>= 4
	}
	for i := first; i < len(span); i++ {
		span[i] = nonindexCodes[16]
	}
}
