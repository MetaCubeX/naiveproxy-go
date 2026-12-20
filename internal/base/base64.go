// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/base64.cc in NaiveProxy v154.0.8037.49-5.

// Package base contains the Chromium utilities shared by URL and network code.
package base

import (
	"math"

	"github.com/metacubex/naiveproxy-go/internal/modp_b64"
)

func base64EncodeAppendModpB64(input string, output []byte) []byte {
	if len(input) > modp_b64.MaxInputLen {
		panic("base64 input too large")
	}
	encodeDataLen := modp_b64.EncodeDataLen(len(input))
	if encodeDataLen > math.MaxInt-len(output) {
		panic("base64 output too large")
	}
	afterSize := len(output) + encodeDataLen
	output = append(output, make([]byte, encodeDataLen)...)
	write := output[afterSize-encodeDataLen:]
	writtenSize := modp_b64.EncodeData(write, input)
	if writtenSize != len(write) {
		panic("incorrect base64 length")
	}
	return output
}

func Base64Encode(input string) string {
	var output []byte
	output = Base64EncodeAppend(input, output)
	return string(output)
}

func Base64EncodeAppend(input string, output []byte) []byte {
	// kSimdutfBase64Encode is disabled in the pinned build.
	return base64EncodeAppendModpB64(input, output)
}
