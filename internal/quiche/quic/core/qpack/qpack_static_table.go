// Copyright 2018 The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_static_table.{h,cc}.

package qpack

import (
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/hpack"
)

type QpackStaticEntry = hpack.HpackStaticEntry
type QpackStaticTable = hpack.HpackStaticTable

func QpackStaticTableVector() []QpackStaticEntry { return qpackStaticTable[:] }

var sharedStaticTable *QpackStaticTable
var initStaticTable sync.Once

func ObtainQpackStaticTable() *QpackStaticTable {
	initStaticTable.Do(func() {
		table := new(QpackStaticTable)
		table.Initialize(QpackStaticTableVector())
		base.Check(table.IsInitialized(), "empty QPACK static table")
		sharedStaticTable = table
	})
	return sharedStaticTable
}
