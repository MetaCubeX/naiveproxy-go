// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/network_anonymization_key.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// The proxy only creates same-site transient keys in the general partition.
// Each new opaque site has its own nonce. Copies of a key share the site.
type NetworkAnonymizationKey struct {
	topFrameSite *url.OriginNonce
}

func CreateTransient() NetworkAnonymizationKey {
	siteWithOpaqueOrigin := new(url.OriginNonce)
	return NetworkAnonymizationKey{topFrameSite: siteWithOpaqueOrigin}
}

// Token supplies the ordering key for ClientSocketPool::GroupId. An empty
// NetworkAnonymizationKey has no site.
func (k NetworkAnonymizationKey) Token() (base.Token, error) {
	if k.topFrameSite == nil {
		return base.Token{}, nil
	}
	return k.topFrameSite.Token()
}
