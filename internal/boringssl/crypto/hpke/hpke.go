// Copyright 2020 The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/hpke/hpke.cc in NaiveProxy v154.0.8037.49-5.

// Package hpke implements the RFC 9180 base-mode sender used by ECH.
package hpke

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/curve25519"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/hkdf"
)

const (
	DHKEMX25519HKDFSHA256 = 0x0020
	HKDFSHA256            = 0x0001
	AES128GCM             = 0x0001
	AES256GCM             = 0x0002
	ChaCha20Poly1305      = 0x0003
)

type Context struct {
	aeadID    uint16
	aeadCtx   aead.Context
	baseNonce []byte
	seq       uint64
}

const hpkeVersionID = "HPKE-v1"

func labeledExtract(salt, suiteID []byte, label string, ikm []byte) []byte {
	labeledIKM := append([]byte(hpkeVersionID), suiteID...)
	labeledIKM = append(labeledIKM, label...)
	labeledIKM = append(labeledIKM, ikm...)
	return hkdf.Extract(sha256.New, labeledIKM, salt)
}

func labeledExpand(prk, suiteID []byte, label string, info []byte, length int) []byte {
	labeledInfo := binary.BigEndian.AppendUint16(nil, uint16(length))
	labeledInfo = append(labeledInfo, hpkeVersionID...)
	labeledInfo = append(labeledInfo, suiteID...)
	labeledInfo = append(labeledInfo, label...)
	labeledInfo = append(labeledInfo, info...)
	return hkdf.Expand(sha256.New, prk, labeledInfo, length)
}

func kemSuiteID() []byte {
	return binary.BigEndian.AppendUint16([]byte("KEM"), DHKEMX25519HKDFSHA256)
}

func dhkemExtractAndExpand(dh, kemContext []byte) []byte {
	suiteID := kemSuiteID()
	prk := labeledExtract(nil, suiteID, "eae_prk", dh)
	return labeledExpand(prk, suiteID, "shared_secret", kemContext, sha256.Size)
}

func x25519EncapWithSeed(peerPublicKey []byte, seed *[curve25519.PrivateKeyLen]byte) (enc, sharedSecret []byte, err error) {
	var public [curve25519.PublicValueLen]byte
	if err := curve25519.PublicFromPrivate(&public, seed); err != nil {
		return nil, nil, err
	}
	var dh [curve25519.SharedKeyLen]byte
	if len(peerPublicKey) != curve25519.PublicValueLen ||
		!curve25519.X25519(&dh, seed, (*[curve25519.PublicValueLen]byte)(peerPublicKey)) {
		return nil, nil, errors.New("HPKE: invalid peer key")
	}
	kemContext := append(public[:], peerPublicKey...)
	return public[:], dhkemExtractAndExpand(dh[:], kemContext), nil
}

func AEAD(id uint16) *aead.Algorithm {
	switch id {
	case AES128GCM:
		return aead.AES128GCM()
	case AES256GCM:
		return aead.AES256GCM()
	case ChaCha20Poly1305:
		return aead.ChaCha20Poly1305()
	}
	return nil
}

func (c *Context) fullSuiteID() []byte {
	suiteID := binary.BigEndian.AppendUint16([]byte("HPKE"), DHKEMX25519HKDFSHA256)
	suiteID = binary.BigEndian.AppendUint16(suiteID, HKDFSHA256)
	return binary.BigEndian.AppendUint16(suiteID, c.aeadID)
}

const modeBase = 0

func (c *Context) keySchedule(sharedSecret, info []byte) error {
	suiteID := c.fullSuiteID()
	pskIDHash := labeledExtract(nil, suiteID, "psk_id_hash", nil)
	infoHash := labeledExtract(nil, suiteID, "info_hash", info)
	context := append([]byte{modeBase}, pskIDHash...)
	context = append(context, infoHash...)
	secret := labeledExtract(sharedSecret, suiteID, "secret", nil)

	algorithm := AEAD(c.aeadID)
	if algorithm == nil {
		return errors.New("HPKE: unsupported AEAD")
	}
	key := labeledExpand(secret, suiteID, "key", context, algorithm.KeyLength())
	var err error
	c.aeadCtx, err = algorithm.InitWithDirection(key, aead.Seal)
	if err != nil {
		return err
	}
	c.baseNonce = labeledExpand(secret, suiteID, "base_nonce", context, algorithm.NonceLength())
	// The ECH sender never exports key material.
	return nil
}

func (c *Context) SetupSender(aeadID uint16, peerPublicKey, info []byte) ([]byte, error) {
	var seed [curve25519.PrivateKeyLen]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	return c.setupSenderWithSeed(aeadID, peerPublicKey, info, &seed)
}

func (c *Context) setupSenderWithSeed(aeadID uint16, peerPublicKey, info []byte, seed *[curve25519.PrivateKeyLen]byte) ([]byte, error) {
	*c = Context{aeadID: aeadID}
	enc, secret, err := x25519EncapWithSeed(peerPublicKey, seed)
	if err != nil {
		return nil, err
	}
	if err := c.keySchedule(secret, info); err != nil {
		return nil, err
	}
	return enc, nil
}

func (c *Context) nonce(out []byte) {
	binary.BigEndian.PutUint64(out[len(out)-8:], c.seq)
	for i := range out {
		out[i] ^= c.baseNonce[i]
	}
}

func (c *Context) Seal(out, in, ad []byte) (int, error) {
	if c.seq == math.MaxUint64 {
		return 0, errors.New("HPKE: sequence number overflow")
	}
	var nonce [aead.MaxNonceLength]byte
	n := c.aeadCtx.NonceSize()
	c.nonce(nonce[:n])
	written, err := c.aeadCtx.SealInto(out, nonce[:n], in, ad)
	if err != nil {
		return 0, err
	}
	c.seq++
	return written, nil
}

func (c *Context) MaxOverhead() int { return c.aeadCtx.Overhead() }
func (c *Context) AEADID() uint16   { return c.aeadID }
