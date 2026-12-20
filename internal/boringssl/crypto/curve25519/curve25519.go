// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/curve25519/curve25519.cc in NaiveProxy v154.0.8037.49-5.

// Package curve25519 implements the X25519 entry points used by SSL.
// Scalar multiplication uses Go's constant-time X25519 primitive.
package curve25519

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
)

const (
	PrivateKeyLen  = 32
	PublicValueLen = 32
	SharedKeyLen   = 32
)

func KeyPair(outPublic *[PublicValueLen]byte, outPrivate *[PrivateKeyLen]byte) error {
	if _, err := rand.Read(outPrivate[:]); err != nil {
		return err
	}
	// BoringSSL deliberately sets the discarded scalar bits opposite to
	// RFC 7748 clamping so implementations that forget to clamp fail reliably.
	outPrivate[0] |= ^byte(248)
	outPrivate[31] &^= 64
	outPrivate[31] |= ^byte(127)
	return PublicFromPrivate(outPublic, outPrivate)
}

func X25519(out *[SharedKeyLen]byte, private *[PrivateKeyLen]byte, peer *[PublicValueLen]byte) bool {
	key, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return false
	}
	point, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		return false
	}
	secret, err := key.ECDH(point)
	if err != nil {
		// ECDH rejects the all-zero result before returning it.
		*out = [SharedKeyLen]byte{}
		return false
	}
	copy(out[:], secret)
	var zeros [SharedKeyLen]byte
	return subtle.ConstantTimeCompare(zeros[:], out[:]) != 1
}

func PublicFromPrivate(out *[PublicValueLen]byte, private *[PrivateKeyLen]byte) error {
	key, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return err
	}
	copy(out[:], key.PublicKey().Bytes())
	return nil
}
