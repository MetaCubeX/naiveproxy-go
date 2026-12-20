// Copyright 2017 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/evp/p_ed25519.cc in NaiveProxy v154.0.8037.49-5.

package evp

import bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"

// Ed25519 participates in the peer SPKI decoder from ssl/ssl_privkey.cc.
// The PKI chain verifier and NaiveProxy's signature preferences have their
// own, narrower algorithm lists.
var Ed25519 = &PKeyAlgorithm{method: &pkeyASN1Method{
	id: KeyEd25519, oid: "\x2b\x65\x70",
	pubDecode: ed25519PubDecode, pubEncode: ed25519PubEncode,
	pkeySize: ed25519Size, pkeyBits: ed25519Bits,
}}

func ed25519SetPubRaw(alg *PKeyAlgorithm, out *PKey, in []byte) bool {
	if len(in) != 32 {
		return false
	}
	pub := new([32]byte)
	copy(pub[:], in)
	out.set0(alg.method, pkeyData{Ed25519: pub})
	return true
}

func ed25519PubDecode(alg *PKeyAlgorithm, out *PKey, params, key *bs.CBS) decodeResult {
	if params.Len() != 0 {
		return decodeError
	}
	if ed25519SetPubRaw(alg, out, key.Data()) {
		return decodeOK
	}
	return decodeError
}

func ed25519PubEncode(out *bs.CBB, key *PKey) bool {
	var spki, algorithm, keyBitstring bs.CBB
	if !out.AddASN1(&spki, bs.Sequence) ||
		!spki.AddASN1(&algorithm, bs.Sequence) ||
		!algorithm.AddASN1Element(bs.Object, []byte(key.ameth.oid)) ||
		!spki.AddASN1(&keyBitstring, bs.BitString) ||
		!keyBitstring.AddU8(0) ||
		!keyBitstring.AddBytes(key.Ed25519[:]) ||
		!out.Flush() {
		return false
	}
	return true
}

func ed25519Size(*PKey) int { return 64 }
func ed25519Bits(*PKey) int { return 253 }
