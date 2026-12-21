// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/buf/buf.cc in NaiveProxy v154.0.8037.49-5.

// Package buf implements the BUF_MEM operations used by TLS.
// A slice holds BUF_MEM's data pointer, length, and capacity.
package buf

func Reserve(buf *[]byte, capacity int) bool {
	if capacity < 0 {
		return false
	}
	if cap(*buf) >= capacity {
		return true
	}
	n := capacity + 3
	if n < capacity {
		return false
	}
	n = n / 3
	allocSize := n * 4
	if allocSize/4 != n {
		return false
	}
	newBuf := make([]byte, len(*buf), allocSize)
	// OPENSSL_realloc copies the whole previous allocation, including
	// reserved bytes which the caller has not committed to length yet.
	copy(newBuf[:cap(*buf)], (*buf)[:cap(*buf)])
	*buf = newBuf
	return true
}

func Append(buf *[]byte, in []byte) bool {
	if len(in) == 0 {
		return true
	}
	newLen := len(*buf) + len(in)
	if newLen < len(in) {
		return false
	}
	if !Reserve(buf, newLen) {
		return false
	}
	copy((*buf)[len(*buf):newLen], in)
	*buf = (*buf)[:newLen]
	return true
}
