// Copyright 2016 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/bytestring/asn1_compat.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package bytestring

import "math"

// FinishI2D uses a slice cursor for the legacy advancing output pointer.
func (b *CBB) FinishI2D(outp *[]byte) int {
	var der []byte
	if !b.Finish(&der) {
		return -1
	}
	if len(der) > math.MaxInt32 {
		return -1
	}
	if outp != nil {
		if *outp == nil {
			*outp = der
		} else {
			copy((*outp)[:len(der)], der)
			*outp = (*outp)[len(der):]
		}
	}
	return len(der)
}
