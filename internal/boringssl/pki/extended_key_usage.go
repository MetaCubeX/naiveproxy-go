// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/extended_key_usage.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

func ParseEKUExtension(value der.Input, oids *[]der.Input) bool {
	p := der.NewParser(value)
	var seq der.Parser
	if !p.ReadSequence(&seq) || !seq.HasMore() {
		return false
	}
	for seq.HasMore() {
		var oid der.Input
		if !seq.ReadTag(bs.Object, &oid) {
			return false
		}
		*oids = append(*oids, oid)
	}
	return !p.HasMore()
}
