// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/structured_headers.h in NaiveProxy v154.0.8037.49-5.

package http

import "github.com/metacubex/naiveproxy-go/internal/quiche/common"

type Item = common.Item
type ParameterizedMember = common.ParameterizedMember
type List = common.List
type Parameters = common.Parameters
type Parameter = common.Parameter

func NewItemMember(id Item, ps Parameters) ParameterizedMember {
	return common.NewItemMember(id, ps)
}

func SerializeItem(value Item) (string, bool) {
	return common.SerializeItem(value)
}

func SerializeList(value List) (string, bool) {
	return common.SerializeList(value)
}
