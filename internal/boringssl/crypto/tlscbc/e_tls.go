// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/cipher/e_tls.cc in NaiveProxy v154.0.8037.49-5.

package tlscbc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
)

// Context is the explicit-IV AES-CBC-SHA1 variant used in TLS 1.2.
type Context struct {
	block   cipher.Block
	hmac    hash.Hash
	macKey  [sha1.Size]byte
	encrypt bool
}

// The explicit-IV suites use the default SHA-1 tag and a composite
// MAC key followed by the AES key. There is no implicit IV.
func New(key []byte, encrypt bool) (*Context, error) {
	if len(key) != sha1.Size+16 && len(key) != sha1.Size+32 {
		return nil, errors.New("TLS CBC: invalid key size")
	}
	ctx := &Context{encrypt: encrypt}
	copy(ctx.macKey[:], key[:sha1.Size])
	block, err := aes.NewCipher(key[sha1.Size:])
	if err != nil {
		return nil, err
	}
	ctx.block = block
	ctx.hmac = hmac.New(sha1.New, ctx.macKey[:])
	return ctx, nil
}

func (a *Context) NonceSize() int { return aes.BlockSize }
func (a *Context) Overhead() int  { return sha1.Size + aes.BlockSize }

func (a *Context) TagLen(n int) int {
	macLen := a.hmac.Size()
	blockSize := a.block.BlockSize()
	padLen := blockSize - ((n + macLen) & (blockSize - 1))
	return macLen + padLen
}

func (a *Context) sealV(out, outTag, nonce, in, ad []byte) (int, error) {
	if !a.encrypt {
		return 0, errors.New("TLS CBC: invalid operation")
	}
	inLen := len(in)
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
	h.Write(in)
	h.Sum(mac[:0])

	encrypt := cipher.NewCBCEncrypter(a.block, nonce)
	const blockSize = aes.BlockSize
	full := inLen &^ (blockSize - 1)
	if full > 0 {
		encrypt.CryptBlocks(out[:full], in[:full])
	}

	tagLen := 0
	if remaining := inLen - full; remaining != 0 {
		// EVP_EncryptUpdate buffers the partial block until the first
		// MAC bytes complete it. Its output straddles the two vectors.
		earlyMACLen := blockSize - remaining
		var block [blockSize]byte
		copy(block[:], in[full:])
		copy(block[remaining:], mac[:earlyMACLen])
		encrypt.CryptBlocks(block[:], block[:])
		copy(out[full:], block[:remaining])
		copy(outTag, block[remaining:])
		tagLen = earlyMACLen
	}

	// Emit complete MAC blocks, then finish the last block with explicit
	// TLS padding. There is no automatic padding in EVP_EncryptFinal.
	full = (len(mac) - tagLen) &^ (blockSize - 1)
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

var errBadDecrypt = errors.New("TLS CBC: bad decrypt")

func (a *Context) openV(data, nonce, ad []byte) (int, bool) {
	if a.encrypt {
		return 0, false
	}
	inLen := len(data)
	if inLen < sha1.Size {
		return 0, false
	}
	if len(nonce) != aes.BlockSize {
		return 0, false
	}
	if len(ad) != 13-2 {
		return 0, false
	}
	decrypt := cipher.NewCBCDecrypter(a.block, nonce)
	// EVP_DecryptUpdate must produce exactly as many bytes as its input.
	// CryptBlocks requires checking for a partial block before calling it.
	if inLen%aes.BlockSize != 0 {
		return 0, false
	}
	decrypt.CryptBlocks(data, data)
	total := len(data)
	const macLen = sha1.Size
	trailerLen := macLen + 256
	if inLen < trailerLen {
		trailerLen = inLen
	}
	body, trailer := data[:total-trailerLen], data[total-trailerLen:]
	paddingOK, trailerMinusPadding := removePadding(trailer)
	dataInTrailerLen := trailerMinusPadding - macLen
	maxDataInTrailerLen := trailerLen - macLen
	dataLen := total - trailerLen + dataInTrailerLen
	var adExtra [2]byte
	binary.BigEndian.PutUint16(adExtra[:], uint16(dataLen))
	mac := digestRecordSHA1(adExtra, ad, body, trailer[:maxDataInTrailerLen], dataInTrailerLen, &a.macKey)
	if mac == nil {
		return 0, false
	}
	recordMAC := copyMAC(trailer, trailerMinusPadding)
	good := subtle.ConstantTimeCompare(recordMAC[:], mac)
	good &= paddingOK
	if good != 1 {
		return 0, false
	}
	return dataLen, true
}
