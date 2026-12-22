// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/extended_key_usage.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

func ParseEKUExtension(extensionValue der.Input, ekuOIDs *[]der.Input) bool {
	extensionParser := der.NewParser(extensionValue)
	var sequenceParser der.Parser
	if !extensionParser.ReadSequence(&sequenceParser) {
		return false
	}
	if !sequenceParser.HasMore() {
		return false
	}
	for sequenceParser.HasMore() {
		var ekuOID der.Input
		if !sequenceParser.ReadTag(bs.Object, &ekuOID) {
			return false
		}
		*ekuOIDs = append(*ekuOIDs, ekuOID)
	}
	if extensionParser.HasMore() {
		return false
	}
	return true
}
