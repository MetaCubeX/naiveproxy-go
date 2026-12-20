// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/broken_alternative_services.cc in NaiveProxy v154.0.8037.49-5.

package serverproperties

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
)

// The explicit proxy uses kProtoQUIC. No HTTP origin job marks the
// alternative service broken for a timed interval.
type brokenAlternativeService struct {
	alternativeService      netbase.HostPortPair
	networkAnonymizationKey netbase.NetworkAnonymizationKey
}

type brokenAlternativeServices struct {
	recentlyBrokenAlternativeServices *base.LRUCache[brokenAlternativeService, int]
}

func newBrokenAlternativeServices(maxEntries int) brokenAlternativeServices {
	return brokenAlternativeServices{base.NewLRUCache[brokenAlternativeService, int](maxEntries)}
}

func (b *brokenAlternativeServices) markRecentlyBroken(service brokenAlternativeService) {
	if b.recentlyBrokenAlternativeServices.Get(service) == nil {
		b.recentlyBrokenAlternativeServices.Put(service, 1)
	}
}

func (b *brokenAlternativeServices) wasRecentlyBroken(service brokenAlternativeService) bool {
	return b.recentlyBrokenAlternativeServices.Get(service) != nil
}

func (b *brokenAlternativeServices) confirm(service brokenAlternativeService) {
	it := b.recentlyBrokenAlternativeServices.Get(service)
	if it != nil {
		b.recentlyBrokenAlternativeServices.Erase(it)
	}
}
