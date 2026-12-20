// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/asn1_util.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

func seekToIssuer(in der.Input, tbs *der.Parser) bool {
	parser := der.NewParser(in)
	var certificate der.Parser
	if !parser.ReadSequence(&certificate) {
		return false
	}
	if parser.HasMore() {
		return false
	}
	if !certificate.ReadSequence(tbs) {
		return false
	}
	var unused bool
	if !tbs.SkipOptionalTag(bs.Constructed|bs.ContextSpecific|0, &unused) {
		return false
	}
	if !tbs.SkipTag(bs.Integer) {
		return false
	}
	if !tbs.SkipTag(bs.Sequence) {
		return false
	}
	return true
}

func seekToSubject(in der.Input, tbs *der.Parser) bool {
	if !seekToIssuer(in, tbs) {
		return false
	}
	if !tbs.SkipTag(bs.Sequence) {
		return false
	}
	if !tbs.SkipTag(bs.Sequence) {
		return false
	}
	return true
}

func seekToSPKI(in der.Input, tbs *der.Parser) bool {
	return seekToSubject(in, tbs) && tbs.SkipTag(bs.Sequence)
}

func extractSPKIFromDERCert(cert der.Input, out *der.Input) bool {
	var parser der.Parser
	if !seekToSPKI(cert, &parser) {
		return false
	}
	var spki der.Input
	if !parser.ReadRawTLV(&spki) {
		return false
	}
	*out = spki
	return true
}

func extractSignatureAlgorithmsFromDERCert(cert der.Input, certSequence, tbsSequence *der.Input) bool {
	parser := der.NewParser(cert)
	var certificate der.Parser
	if !parser.ReadSequence(&certificate) {
		return false
	}
	var tbs der.Parser
	if !certificate.ReadSequence(&tbs) {
		return false
	}
	var unused bool
	if !tbs.SkipOptionalTag(bs.Constructed|bs.ContextSpecific|0, &unused) {
		return false
	}
	if !tbs.SkipTag(bs.Integer) {
		return false
	}
	var tbsAlgorithm der.Input
	if !tbs.ReadRawTLV(&tbsAlgorithm) {
		return false
	}
	var certAlgorithm der.Input
	if !certificate.ReadRawTLV(&certAlgorithm) {
		return false
	}
	*certSequence = certAlgorithm
	*tbsSequence = tbsAlgorithm
	return true
}
