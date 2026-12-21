// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/mlkem/mlkem.cc.inc in NaiveProxy v154.0.8037.49-5.

// Package mlkem provides ML-KEM-768 for the TLS hybrid key exchange.
package mlkem

import (
	"crypto/rand"
	"crypto/subtle"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

type publicKey struct {
	t                  vector
	rho, publicKeyHash [32]byte
	m                  matrix
}

type PrivateKey768 struct {
	pub             publicKey
	s               vector
	foFailureSecret [32]byte
}

func decryptCPA(out []byte, priv *PrivateKey768, ciphertext []byte) {
	var u vector
	vectorDecode10(&u, ciphertext)
	vectorDecompress(&u, du)
	vectorNTT(&u)
	var v scalar
	scalarDecode4(&v, ciphertext[compressedVectorSize:])
	scalarDecompress(&v, dv)
	var mask scalar
	scalarInnerProduct(&mask, &priv.s, &u)
	scalarInverseNTT(&mask)
	scalarSub(&v, &mask)
	scalarCompress(&v, 1)
	scalarEncode1(out, &v)
}

func marshalPublicKey(out *bs.CBB, pub *publicKey) bool {
	var v []byte
	if !out.AddSpace(&v, encodedVectorSize) {
		return false
	}
	vectorEncode(v, &pub.t, 12)
	return out.AddBytes(pub.rho[:])
}

func generateKeyExternalSeed(out *[PublicKeyBytes]byte, priv *PrivateKey768, seed *[SeedBytes]byte) {
	var augmentedSeed [33]byte
	copy(augmentedSeed[:32], seed[:])
	augmentedSeed[32] = rank
	var hashed [64]byte
	hashG(&hashed, augmentedSeed[:])
	rho, sigma := hashed[:32], hashed[32:]
	copy(priv.pub.rho[:], rho)
	matrixExpand(&priv.pub.m, &priv.pub.rho)
	var counter byte
	vectorGenerateSecretEta2(&priv.s, &counter, sigma)
	vectorNTT(&priv.s)
	var e vector
	vectorGenerateSecretEta2(&e, &counter, sigma)
	vectorNTT(&e)
	matrixMultTranspose(&priv.pub.t, &priv.pub.m, &priv.s)
	vectorAdd(&priv.pub.t, &e)
	var cbb bs.CBB
	cbb.InitFixed(out[:])
	if !marshalPublicKey(&cbb, &priv.pub) {
		panic("ML-KEM-768: incorrect public key size")
	}
	hashH(&priv.pub.publicKeyHash, out[:])
	copy(priv.foFailureSecret[:], seed[32:])
}

func encryptCPA(out *[CiphertextBytes]byte, pub *publicKey, message, randomness []byte) {
	var counter byte
	var secret vector
	vectorGenerateSecretEta2(&secret, &counter, randomness)
	vectorNTT(&secret)
	var e vector
	vectorGenerateSecretEta2(&e, &counter, randomness)
	var input [33]byte
	copy(input[:32], randomness)
	input[32] = counter
	var scalarError scalar
	scalarCenteredBinomialDistributionEta2WithPRF(&scalarError, &input)
	var u vector
	matrixMult(&u, &pub.m, &secret)
	vectorInverseNTT(&u)
	vectorAdd(&u, &e)
	var v scalar
	scalarInnerProduct(&v, &pub.t, &secret)
	scalarInverseNTT(&v)
	scalarAdd(&v, &scalarError)
	var expandedMessage scalar
	scalarDecode1(&expandedMessage, message)
	scalarDecompress(&expandedMessage, 1)
	scalarAdd(&v, &expandedMessage)
	vectorCompress(&u, du)
	vectorEncode(out[:], &u, 10)
	scalarCompress(&v, dv)
	scalarEncode4(out[compressedVectorSize:], &v)
}

func decap(out *[SharedSecretBytes]byte, ciphertext []byte, priv *PrivateKey768) {
	var decrypted, keyAndRandomness [64]byte
	decryptCPA(decrypted[:32], priv, ciphertext)
	copy(decrypted[32:], priv.pub.publicKeyHash[:])
	hashG(&keyAndRandomness, decrypted[:])
	var expected [CiphertextBytes]byte
	encryptCPA(&expected, &priv.pub, decrypted[:32], keyAndRandomness[32:])
	var failureKey [32]byte
	kdf(&failureKey, &priv.foFailureSecret, ciphertext)
	equal := subtle.ConstantTimeCompare(ciphertext, expected[:])
	for i := range out {
		out[i] = byte(subtle.ConstantTimeSelect(equal, int(keyAndRandomness[i]), int(failureKey[i])))
	}
}

// GenerateKey768 generates the client key share from a fresh 64-byte seed.
func GenerateKey768(out *[PublicKeyBytes]byte, priv *PrivateKey768) error {
	var seed [SeedBytes]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return err
	}
	generateKeyExternalSeed(out, priv, &seed)
	return nil
}

// Decap768 rejects unexpected lengths. As in MLKEM768_decap, correctly sized
// ciphertexts use implicit rejection and never expose the validity bit.
func Decap768(out *[SharedSecretBytes]byte, ciphertext []byte, priv *PrivateKey768) bool {
	if len(ciphertext) != CiphertextBytes {
		_, _ = rand.Read(out[:])
		return false
	}
	decap(out, ciphertext, priv)
	return true
}
