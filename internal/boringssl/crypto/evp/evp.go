// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/evp/evp.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package evp

import "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"

func (key *PKey) Size() int {
	if key != nil && key.ameth != nil && key.ameth.pkeySize != nil {
		return key.ameth.pkeySize(key)
	}
	return 0
}

func (key *PKey) Bits() int {
	if key != nil && key.ameth != nil && key.ameth.pkeyBits != nil {
		return key.ameth.pkeyBits(key)
	}
	return 0
}

func (key *PKey) ID() KeyID {
	if key.ameth == nil {
		return 0
	}
	return key.ameth.id
}

func (key *PKey) set0(method *pkeyASN1Method, data pkeyData) {
	key.ameth = method
	key.pkeyData = data
}

func (p *PKeyContext) setSignatureMD(md *digest.MD) bool {
	return p.ctrl(-1, opTypeSig, ctrlMD, 0, md)
}
