// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/ssl_key_share.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/curve25519"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/fipsmodule/mlkem"
)

const (
	GroupP256           uint16 = 23
	GroupP384           uint16 = 24
	GroupP521           uint16 = 25
	GroupX25519         uint16 = 29
	GroupX25519MLKEM768 uint16 = 0x11ec
	// Recognized by the group filter, not offered by this client.
	groupMLKEM1024 uint16 = 0x0202
)

type keyShare interface {
	groupID() uint16
	generate(out *bs.CBB) error
	decap(outAlert *byte, ciphertext []byte) ([]byte, error)
}

// TLS 1.2 ECDHE requires Encap in the client role, while TLS 1.3 only
// needs Generate and Decap.
type ecdheKeyShare interface {
	keyShare
	encap(out *bs.CBB, outAlert *byte, peer []byte) ([]byte, error)
}

type ecKeyShare struct {
	key   *ecdh.PrivateKey
	curve ecdh.Curve
	id    uint16
}

func (k *ecKeyShare) groupID() uint16 { return k.id }

func (k *ecKeyShare) generate(out *bs.CBB) error {
	key, err := k.curve.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	k.key = key
	if !out.AddBytes(key.PublicKey().Bytes()) {
		return ERR_R_INTERNAL_ERROR
	}
	return nil
}

func (k *ecKeyShare) decap(outAlert *byte, ciphertext []byte) ([]byte, error) {
	*outAlert = SSL_AD_INTERNAL_ERROR
	if len(ciphertext) == 0 || ciphertext[0] != 4 {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return nil, SSL_R_BAD_ECPOINT
	}
	peer, err := k.curve.NewPublicKey(ciphertext)
	if err != nil {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return nil, SSL_R_BAD_ECPOINT
	}
	secret, err := k.key.ECDH(peer)
	if err != nil {
		return nil, errors.New("EC scalar multiplication failed")
	}
	return secret, nil
}

func (k *ecKeyShare) encap(out *bs.CBB, outAlert *byte, peer []byte) ([]byte, error) {
	*outAlert = SSL_AD_INTERNAL_ERROR
	if err := k.generate(out); err != nil {
		return nil, err
	}
	return k.decap(outAlert, peer)
}

type x25519KeyShare struct {
	private [curve25519.PrivateKeyLen]byte
}

func (k *x25519KeyShare) groupID() uint16 { return GroupX25519 }

func (k *x25519KeyShare) generate(out *bs.CBB) error {
	var public [curve25519.PublicValueLen]byte
	if err := curve25519.KeyPair(&public, &k.private); err != nil {
		return err
	}
	if !out.AddBytes(public[:]) {
		return ERR_R_INTERNAL_ERROR
	}
	return nil
}

func (k *x25519KeyShare) encap(out *bs.CBB, outAlert *byte, peer []byte) ([]byte, error) {
	*outAlert = SSL_AD_INTERNAL_ERROR
	if err := k.generate(out); err != nil {
		return nil, err
	}
	return k.decap(outAlert, peer)
}

func (k *x25519KeyShare) decap(outAlert *byte, ciphertext []byte) ([]byte, error) {
	*outAlert = SSL_AD_INTERNAL_ERROR
	var secret [curve25519.SharedKeyLen]byte
	if len(ciphertext) != curve25519.PublicValueLen ||
		!curve25519.X25519(&secret, &k.private, (*[curve25519.PublicValueLen]byte)(ciphertext)) {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return nil, SSL_R_BAD_ECPOINT
	}
	return secret[:], nil
}

type x25519MLKEM768KeyShare struct {
	x25519Private [curve25519.PrivateKeyLen]byte
	mlkemPrivate  mlkem.PrivateKey768
}

func (k *x25519MLKEM768KeyShare) groupID() uint16 { return GroupX25519MLKEM768 }

func (k *x25519MLKEM768KeyShare) generate(out *bs.CBB) error {
	var mlkemPublic [mlkem.PublicKeyBytes]byte
	if err := mlkem.GenerateKey768(&mlkemPublic, &k.mlkemPrivate); err != nil {
		return err
	}
	var x25519Public [curve25519.PublicValueLen]byte
	if err := curve25519.KeyPair(&x25519Public, &k.x25519Private); err != nil {
		return err
	}
	if !out.AddBytes(mlkemPublic[:]) || !out.AddBytes(x25519Public[:]) {
		return ERR_R_INTERNAL_ERROR
	}
	return nil
}

func (k *x25519MLKEM768KeyShare) decap(outAlert *byte, ciphertext []byte) ([]byte, error) {
	*outAlert = SSL_AD_INTERNAL_ERROR
	var secret [mlkem.SharedSecretBytes + curve25519.SharedKeyLen]byte
	if len(ciphertext) != mlkem.CiphertextBytes+curve25519.PublicValueLen ||
		!mlkem.Decap768((*[mlkem.SharedSecretBytes]byte)(secret[:]),
			ciphertext[:mlkem.CiphertextBytes], &k.mlkemPrivate) ||
		!curve25519.X25519((*[curve25519.SharedKeyLen]byte)(secret[mlkem.SharedSecretBytes:]),
			&k.x25519Private, (*[curve25519.PublicValueLen]byte)(ciphertext[mlkem.CiphertextBytes:])) {
		*outAlert = SSL_AD_ILLEGAL_PARAMETER
		return nil, SSL_R_BAD_ECPOINT
	}
	return secret[:], nil
}

// EVP's EC public key identifies named curves by *ec.Group instead of a
// numeric NID. Only these kNamedGroups entries are EC certificate curves.
var namedGroups = [...]struct {
	nid     *ec.Group
	groupID uint16
}{
	{&ec.P256, GroupP256},
	{&ec.P384, GroupP384},
	{&ec.P521, GroupP521},
	// Only the named curves can occur as an EC certificate's group.
	{nil, GroupX25519},
	{nil, GroupX25519MLKEM768},
	{nil, groupMLKEM1024},
}

func DefaultSupportedGroupIDs() []uint16 {
	return []uint16{GroupX25519MLKEM768, GroupX25519, GroupP256, GroupP384}
}

func createKeyShare(id uint16) keyShare {
	switch id {
	case GroupP256:
		return &ecKeyShare{id: id, curve: ecdh.P256()}
	case GroupP384:
		return &ecKeyShare{id: id, curve: ecdh.P384()}
	case GroupP521:
		return &ecKeyShare{id: id, curve: ecdh.P521()}
	case GroupX25519:
		return new(x25519KeyShare)
	case GroupX25519MLKEM768:
		return new(x25519MLKEM768KeyShare)
	default:
		return nil
	}
}

func nidToGroupID(nid *ec.Group) (uint16, bool) {
	for _, group := range namedGroups {
		if group.nid != nil && group.nid == nid {
			return group.groupID, true
		}
	}
	return 0, false
}

func isKnownGroupID(id uint16) bool {
	for _, group := range namedGroups {
		if group.groupID == id {
			return true
		}
	}
	return false
}
