// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/cipher/e_tls.cc in NaiveProxy v154.0.8037.49-5.

package aead

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/tlscbc"
)

// tlsContext is the explicit-IV AES-CBC-SHA1 variant used in TLS 1.2.
type tlsContext struct {
	block   cipher.Block
	hmac    hash.Hash
	macKey  [sha1.Size]byte
	encrypt bool
}

// The explicit-IV suites use the default SHA-1 tag and a composite
// MAC key followed by the AES key. There is no implicit IV.
func tlsInit(key []byte, direction Direction) (*tlsContext, error) {
	if len(key) != sha1.Size+16 && len(key) != sha1.Size+32 {
		return nil, errors.New("TLS CBC: invalid key size")
	}
	ctx := &tlsContext{encrypt: direction == Seal}
	copy(ctx.macKey[:], key[:sha1.Size])
	block, err := aes.NewCipher(key[sha1.Size:])
	if err != nil {
		return nil, err
	}
	ctx.block = block
	ctx.hmac = hmac.New(sha1.New, ctx.macKey[:])
	return ctx, nil
}

func (a *tlsContext) TagLen(n int) int {
	macLen := a.hmac.Size()
	blockSize := a.block.BlockSize()
	padLen := blockSize - ((n + macLen) & (blockSize - 1))
	return macLen + padLen
}

func (a *tlsContext) sealV(v, extra ioVec, outTag, nonce, ad []byte) (int, error) {
	if !a.encrypt {
		return 0, errors.New("TLS CBC: invalid operation")
	}
	iovecs := []ioVec{v, extra}
	inLen := totalLength(iovecs)
	if len(outTag) < a.TagLen(inLen) {
		return 0, errors.New("TLS CBC: output tag too small")
	}
	if len(nonce) != aes.BlockSize {
		return 0, errors.New("TLS CBC: invalid nonce size")
	}
	if len(ad) != 13-2 {
		return 0, errors.New("TLS CBC: invalid additional data size")
	}
	var adExtra [2]byte
	binary.BigEndian.PutUint16(adExtra[:], uint16(inLen))
	var mac [sha1.Size]byte
	h := a.hmac
	h.Reset()
	h.Write(ad)
	h.Write(adExtra[:])
	for _, iovec := range iovecs {
		h.Write(iovec.in)
	}
	h.Sum(mac[:0])

	encrypt := cipher.NewCBCEncrypter(a.block, nonce)
	blockSize := encrypt.BlockSize()
	tagLen := 0
	if !forEachBlockRange(blockSize, iovecs, func(in, out []byte) bool {
		encrypt.CryptBlocks(out, in)
		return true
	}, func(in, out []byte) bool {
		// EVP_EncryptUpdate retains a partial block until the first
		// MAC bytes complete it. Go CBC accepts whole blocks only.
		outLen := len(in) / blockSize * blockSize
		if outLen != 0 {
			encrypt.CryptBlocks(out[:outLen], in[:outLen])
		}
		remaining := len(in) - outLen
		if remaining == 0 {
			return true
		}
		earlyMACLen := blockSize - remaining
		var buf [aes.BlockSize]byte
		copy(buf[:], in[outLen:])
		copy(buf[remaining:], mac[:earlyMACLen])
		encrypt.CryptBlocks(buf[:], buf[:])
		copy(out[outLen:], buf[:remaining])
		copy(outTag, buf[remaining:])
		tagLen = earlyMACLen
		return true
	}) {
		return 0, errors.New("TLS CBC: encryption failed")
	}

	// Emit complete MAC blocks, then finish the last block with explicit
	// TLS padding. There is no automatic padding in EVP_EncryptFinal.
	full := (len(mac) - tagLen) &^ (blockSize - 1)
	if full > 0 {
		encrypt.CryptBlocks(outTag[tagLen:tagLen+full], mac[tagLen:tagLen+full])
		tagLen += full
	}
	copy(outTag[tagLen:], mac[tagLen:])
	paddingLen := blockSize - ((inLen + len(mac)) & (blockSize - 1))
	for i := 0; i < paddingLen; i++ {
		outTag[len(mac)+i] = byte(paddingLen - 1)
	}
	block := outTag[tagLen : tagLen+blockSize]
	encrypt.CryptBlocks(block, block)
	return tagLen + blockSize, nil
}

func (a *tlsContext) openV(v ioVec, nonce, ad []byte) (int, bool) {
	if a.encrypt {
		return 0, false
	}
	iovecs := []ioVec{v}
	inLen := totalLength(iovecs)
	if inLen < a.hmac.Size() {
		return 0, false
	}
	if len(nonce) != aes.BlockSize {
		return 0, false
	}
	if len(ad) != 13-2 {
		return 0, false
	}
	decrypt := cipher.NewCBCDecrypter(a.block, nonce)
	total := 0
	blockSize := decrypt.BlockSize()
	decryptUpdate := func(in, out []byte) bool {
		// EVP_DecryptUpdate must return its input length. CryptBlocks
		// requires rejecting a partial block before the call.
		if len(in)%blockSize != 0 {
			return false
		}
		decrypt.CryptBlocks(out, in)
		total += len(in)
		return true
	}
	if !forEachBlockRange(blockSize, iovecs, decryptUpdate, decryptUpdate) {
		return 0, false
	}

	macLen := a.hmac.Size()
	trailerLen := macLen + 256
	if inLen < trailerLen {
		trailerLen = inLen
	}
	// OpenInto supplies one vector, so GetAndRemoveOutSuffix can always
	// return the trailer in place.
	body, trailer := v.out[:total-trailerLen], v.out[total-trailerLen:]
	var paddingOK, trailerMinusPadding int
	if !tlscbc.RemovePadding(&paddingOK, &trailerMinusPadding, trailer, blockSize, macLen) {
		return 0, false
	}
	dataInTrailerLen := trailerMinusPadding - macLen
	maxDataInTrailerLen := trailerLen - macLen
	dataLen := total - trailerLen + dataInTrailerLen
	var adExtra [2]byte
	binary.BigEndian.PutUint16(adExtra[:], uint16(dataLen))
	mac := tlscbc.DigestRecordSHA1(adExtra, ad, body, trailer[:maxDataInTrailerLen], dataInTrailerLen, &a.macKey)
	if mac == nil {
		return 0, false
	}
	recordMAC := tlscbc.CopyMAC(trailer, trailerMinusPadding)
	good := subtle.ConstantTimeCompare(recordMAC[:], mac)
	good &= paddingOK
	if good != 1 {
		return 0, false
	}
	return dataLen, true
}

func initAESCBCHMACSHA1(key []byte, direction Direction) (Context, error) {
	return tlsInit(key, direction)
}

func (a *tlsContext) NonceSize() int { return aes.BlockSize }
func (a *tlsContext) Overhead() int  { return sha1.Size + aes.BlockSize }

var aes128CBCSHA1TLS = Algorithm{keyLen: sha1.Size + 16, nonceLen: aes.BlockSize, overhead: sha1.Size + aes.BlockSize, initWithDirection: initAESCBCHMACSHA1}
var aes256CBCSHA1TLS = Algorithm{keyLen: sha1.Size + 32, nonceLen: aes.BlockSize, overhead: sha1.Size + aes.BlockSize, initWithDirection: initAESCBCHMACSHA1}

func AES128CBCSHA1TLS() *Algorithm { return &aes128CBCSHA1TLS }
func AES256CBCSHA1TLS() *Algorithm { return &aes256CBCSHA1TLS }
