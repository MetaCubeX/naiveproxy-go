// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/internal.h in NaiveProxy v154.0.8037.49-5.

package mem

import "unsafe"

// BuffersAlias compares the two byte ranges. The addresses are used only
// for this comparison and are never converted back to pointers.
func BuffersAlias(a, b []byte) bool {
	aU := uintptr(unsafe.Pointer(unsafe.SliceData(a)))
	bU := uintptr(unsafe.Pointer(unsafe.SliceData(b)))
	return aU+uintptr(len(a)) > bU && bU+uintptr(len(b)) > aU
}
