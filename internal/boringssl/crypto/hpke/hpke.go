// Copyright 2020 The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/hpke/hpke.cc in NaiveProxy v154.0.8037.49-5.

// Package hpke implements the RFC 9180 base-mode sender used by ECH.
package hpke

import (
	"crypto/rand"
	"errors"
	"math"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/curve25519"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/hkdf"
)

const (
	DHKEMX25519HKDFSHA256 = 0x0020
	HKDFSHA256ID          = 0x0001
	AES128GCMID           = 0x0001
	AES256GCMID           = 0x0002
	ChaCha20Poly1305ID    = 0x0003
)

const hpkeVersionID = "HPKE-v1"

func addLabelString(cbb *bs.CBB, label string) bool {
	return cbb.AddBytes([]byte(label))
}

func labeledExtract(hkdfMD *digest.MD, salt, suiteID []byte, label string, ikm []byte) []byte {
	var labeledIKM bs.CBB
	if !labeledIKM.Init(0) ||
		!addLabelString(&labeledIKM, hpkeVersionID) ||
		!labeledIKM.AddBytes(suiteID) ||
		!addLabelString(&labeledIKM, label) ||
		!labeledIKM.AddBytes(ikm) {
		return nil
	}
	return hkdf.Extract(hkdfMD, labeledIKM.Data(), salt)
}

func labeledExpand(hkdfMD *digest.MD, prk, suiteID []byte, label string, info []byte, length int) []byte {
	var labeledInfo bs.CBB
	if !labeledInfo.Init(0) ||
		!labeledInfo.AddU16(uint16(length)) ||
		!addLabelString(&labeledInfo, hpkeVersionID) ||
		!labeledInfo.AddBytes(suiteID) ||
		!addLabelString(&labeledInfo, label) ||
		!labeledInfo.AddBytes(info) {
		return nil
	}
	return hkdf.Expand(hkdfMD, prk, labeledInfo.Data(), length)
}

func kemSuiteID(kemID uint16) [5]byte {
	return [5]byte{'K', 'E', 'M', byte(kemID >> 8), byte(kemID)}
}

func dhkemExtractAndExpand(kemID uint16, hkdfMD *digest.MD, dh, kemContext []byte) []byte {
	suiteID := kemSuiteID(kemID)
	prk := labeledExtract(hkdfMD, nil, suiteID[:], "eae_prk", dh)
	if prk == nil {
		return nil
	}
	return labeledExpand(hkdfMD, prk, suiteID[:], "shared_secret", kemContext, digest.Size(hkdfMD))
}

// KEM holds the sender operation used by ECH. Its only key encapsulation
// mechanism takes a fixed-size X25519 seed.
type KEM struct {
	id            uint16
	encapWithSeed func(*KEM, []byte, *[curve25519.PrivateKeyLen]byte) ([]byte, []byte, error)
}

func x25519EncapWithSeed(kem *KEM, peerPublicKey []byte, seed *[curve25519.PrivateKeyLen]byte) (enc, sharedSecret []byte, err error) {
	var public [curve25519.PublicValueLen]byte
	if err := curve25519.PublicFromPrivate(&public, seed); err != nil {
		return nil, nil, err
	}
	var dh [curve25519.SharedKeyLen]byte
	if len(peerPublicKey) != curve25519.PublicValueLen ||
		!curve25519.X25519(&dh, seed, (*[curve25519.PublicValueLen]byte)(peerPublicKey)) {
		return nil, nil, errors.New("HPKE: invalid peer key")
	}
	var kemContext [2 * curve25519.PublicValueLen]byte
	copy(kemContext[:], public[:])
	copy(kemContext[curve25519.PublicValueLen:], peerPublicKey)
	sharedSecret = dhkemExtractAndExpand(kem.id, digest.SHA256(), dh[:], kemContext[:])
	if sharedSecret == nil {
		return nil, nil, errors.New("HPKE: shared secret derivation failed")
	}
	return public[:], sharedSecret, nil
}

var x25519HKDFSHA256 = KEM{DHKEMX25519HKDFSHA256, x25519EncapWithSeed}

func X25519HKDFSHA256() *KEM { return &x25519HKDFSHA256 }

type KDF struct {
	id         uint16
	hkdfMDFunc func() *digest.MD
}

var hkdfSHA256 = KDF{HKDFSHA256ID, digest.SHA256}

func HKDFSHA256() *KDF      { return &hkdfSHA256 }
func (kdf *KDF) ID() uint16 { return kdf.id }

type AEAD struct {
	id       uint16
	aeadFunc func() *aead.Algorithm
}

var aes128GCM = AEAD{AES128GCMID, aead.AES128GCM}
var aes256GCM = AEAD{AES256GCMID, aead.AES256GCM}
var chaCha20Poly1305 = AEAD{ChaCha20Poly1305ID, aead.ChaCha20Poly1305}

func AES128GCM() *AEAD                { return &aes128GCM }
func AES256GCM() *AEAD                { return &aes256GCM }
func ChaCha20Poly1305() *AEAD         { return &chaCha20Poly1305 }
func (a *AEAD) ID() uint16            { return a.id }
func (a *AEAD) AEAD() *aead.Algorithm { return a.aeadFunc() }

// EVP_HPKE_CTX in include/openssl/hpke.h.
type Context struct {
	kem            *KEM
	aead           *AEAD
	kdf            *KDF
	aeadCtx        aead.Context
	baseNonce      []byte
	exporterSecret []byte
	seq            uint64
	isSender       bool
}

func (c *Context) fullSuiteID() [10]byte {
	return [10]byte{
		'H', 'P', 'K', 'E',
		byte(c.kem.id >> 8), byte(c.kem.id),
		byte(c.kdf.id >> 8), byte(c.kdf.id),
		byte(c.aead.id >> 8), byte(c.aead.id),
	}
}

const modeBase = 0

func (c *Context) keySchedule(mode byte, sharedSecret, info []byte) error {
	suiteID := c.fullSuiteID()
	hkdfMD := c.kdf.hkdfMDFunc()
	pskIDHash := labeledExtract(hkdfMD, nil, suiteID[:], "psk_id_hash", nil)
	if pskIDHash == nil {
		return errors.New("HPKE: PSK ID hash failed")
	}
	infoHash := labeledExtract(hkdfMD, nil, suiteID[:], "info_hash", info)
	if infoHash == nil {
		return errors.New("HPKE: info hash failed")
	}

	var storage [1 + 2*digest.MaxMDSize]byte
	var context []byte
	var contextCBB bs.CBB
	contextCBB.InitFixed(storage[:])
	if !contextCBB.AddU8(mode) ||
		!contextCBB.AddBytes(pskIDHash) ||
		!contextCBB.AddBytes(infoHash) ||
		!contextCBB.Finish(&context) {
		return errors.New("HPKE: invalid key schedule context")
	}
	secret := labeledExtract(hkdfMD, sharedSecret, suiteID[:], "secret", nil)
	if secret == nil {
		return errors.New("HPKE: secret derivation failed")
	}
	algorithm := c.aead.AEAD()
	key := labeledExpand(hkdfMD, secret, suiteID[:], "key", context, algorithm.KeyLength())
	if key == nil {
		return errors.New("HPKE: key derivation failed")
	}
	var err error
	c.aeadCtx, err = algorithm.Init(key)
	if err != nil {
		return err
	}
	c.baseNonce = labeledExpand(hkdfMD, secret, suiteID[:], "base_nonce", context, algorithm.NonceLength())
	if c.baseNonce == nil {
		return errors.New("HPKE: nonce derivation failed")
	}
	c.exporterSecret = labeledExpand(hkdfMD, secret, suiteID[:], "exp", context, digest.Size(hkdfMD))
	if c.exporterSecret == nil {
		return errors.New("HPKE: exporter secret derivation failed")
	}
	return nil
}

func (c *Context) SetupSender(kem *KEM, kdf *KDF, algorithm *AEAD, peerPublicKey, info []byte) ([]byte, error) {
	var seed [curve25519.PrivateKeyLen]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	return c.setupSenderWithSeed(kem, kdf, algorithm, peerPublicKey, info, &seed)
}

func (c *Context) setupSenderWithSeed(kem *KEM, kdf *KDF, algorithm *AEAD, peerPublicKey, info []byte, seed *[curve25519.PrivateKeyLen]byte) ([]byte, error) {
	*c = Context{}
	c.isSender = true
	c.kem = kem
	c.kdf = kdf
	c.aead = algorithm
	enc, secret, err := kem.encapWithSeed(kem, peerPublicKey, seed)
	if err != nil {
		*c = Context{}
		return nil, err
	}
	if err := c.keySchedule(modeBase, secret, info); err != nil {
		*c = Context{}
		return nil, err
	}
	return enc, nil
}

func (c *Context) nonce(out []byte) {
	for i := range out {
		out[i] = 0
	}
	seqCopy := c.seq
	for i := 0; i < 8; i++ {
		out[len(out)-i-1] = byte(seqCopy)
		seqCopy >>= 8
	}
	for i := range out {
		out[i] ^= c.baseNonce[i]
	}
}

func (c *Context) Seal(out, in, ad []byte) (int, error) {
	if !c.isSender {
		return 0, errors.New("HPKE: not a sender")
	}
	if c.seq == math.MaxUint64 {
		return 0, errors.New("HPKE: sequence number overflow")
	}
	var nonce [aead.MaxNonceLength]byte
	n := c.aeadCtx.NonceSize()
	c.nonce(nonce[:n])
	written, err := aead.SealInto(c.aeadCtx, out, nonce[:n], in, ad)
	if err != nil {
		return 0, err
	}
	c.seq++
	return written, nil
}

func (c *Context) MaxOverhead() int { return c.aeadCtx.Overhead() }
func (c *Context) AEAD() *AEAD      { return c.aead }
func (c *Context) KDF() *KDF        { return c.kdf }
