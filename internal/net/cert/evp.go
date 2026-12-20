// Copyright 2025 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of crypto/evp.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
)

func publicKeyFromBytes(in []byte) *evp.PKey {
	var cbs bs.CBS
	cbs.Init(in)
	key := evp.ParsePublicKey(&cbs)
	if cbs.Len() != 0 {
		key = nil
	}
	return key
}
