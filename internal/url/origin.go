// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/origin.cc in NaiveProxy v154.0.8037.49-5.

package url

import (
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/base"
)

// Origin::Nonce is materialized once, on first inspection. A network key
// may be used concurrently by the preamble getter and its connections.
type OriginNonce struct {
	once     sync.Once
	rawToken base.Token
	err      error
}

func (n *OriginNonce) Token() (base.Token, error) {
	n.once.Do(func() { n.rawToken, n.err = base.CreateRandomToken() })
	return n.rawToken, n.err
}
