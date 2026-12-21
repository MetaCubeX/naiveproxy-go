// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of ssl/ssl_cipher.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"crypto/sha1"
	"sort"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
)

type keyExchange uint32
type authType uint32
type cipherType uint32
type cipherMAC uint32
type handshakeMAC uint32

const (
	kRSA keyExchange = 1 << iota
	kECDHE
	kPSK
	kGeneric
)

const (
	aRSASign authType = 1 << iota
	aRSADecrypt
	aECDSA
	aPSK
	aGeneric
	aCert = aRSASign | aRSADecrypt | aECDSA
)

const (
	tripleDES cipherType = 1 << iota
	aes128CBC
	aes256CBC
	aes128GCM
	aes256GCM
	chacha20Poly1305
	aesAll = aes128CBC | aes256CBC | aes128GCM | aes256GCM
)

const (
	macSHA1 cipherMAC = 1 << iota
	macSHA256
	macAEAD
)

const (
	prfDefault handshakeMAC = 1 << iota
	prfSHA256
	prfSHA384
)

const ssl3Version uint16 = 0x0300

// TLS cipher protocol IDs from include/openssl/ssl.h.
const (
	SSL_CIPHER_AES_128_GCM_SHA256                        = 0x1301
	SSL_CIPHER_AES_256_GCM_SHA384                        = 0x1302
	SSL_CIPHER_CHACHA20_POLY1305_SHA256                  = 0x1303
	SSL_CIPHER_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256       = 0xc02b
	SSL_CIPHER_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384       = 0xc02c
	SSL_CIPHER_ECDHE_RSA_WITH_AES_128_GCM_SHA256         = 0xc02f
	SSL_CIPHER_ECDHE_RSA_WITH_AES_256_GCM_SHA384         = 0xc030
	SSL_CIPHER_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256   = 0xcca8
	SSL_CIPHER_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = 0xcca9
	SSL_CIPHER_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256   = 0xccac
	SSL_CIPHER_ECDHE_ECDSA_WITH_AES_128_CBC_SHA          = 0xc009
	SSL_CIPHER_ECDHE_ECDSA_WITH_AES_256_CBC_SHA          = 0xc00a
	SSL_CIPHER_ECDHE_RSA_WITH_AES_128_CBC_SHA            = 0xc013
	SSL_CIPHER_ECDHE_RSA_WITH_AES_256_CBC_SHA            = 0xc014
	SSL_CIPHER_ECDHE_PSK_WITH_AES_128_CBC_SHA            = 0xc035
	SSL_CIPHER_ECDHE_PSK_WITH_AES_256_CBC_SHA            = 0xc036
	SSL_CIPHER_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256       = 0xc023
	SSL_CIPHER_ECDHE_RSA_WITH_AES_128_CBC_SHA256         = 0xc027
	SSL_CIPHER_RSA_WITH_AES_128_GCM_SHA256               = 0x009c
	SSL_CIPHER_RSA_WITH_AES_256_GCM_SHA384               = 0x009d
	SSL_CIPHER_RSA_WITH_AES_128_CBC_SHA                  = 0x002f
	SSL_CIPHER_RSA_WITH_AES_256_CBC_SHA                  = 0x0035
	SSL_CIPHER_PSK_WITH_AES_128_CBC_SHA                  = 0x008c
	SSL_CIPHER_PSK_WITH_AES_256_CBC_SHA                  = 0x008d
	SSL_CIPHER_RSA_WITH_3DES_EDE_CBC_SHA                 = 0x000a
)

// Cipher is the read-only SSL_CIPHER shared by a session and its QUIC callbacks.
type Cipher struct {
	name, standardName string
	protocolID         uint16
	algorithmMKey      keyExchange
	algorithmAuth      authType
	algorithmEnc       cipherType
	algorithmMAC       cipherMAC
	algorithmPRF       handshakeMAC
}

// kCiphers is ordered by wire ID for SSL_get_cipher_by_value. Chromium's
// strict cipher command operates on the full list before sending ClientHello.
var ciphers = [...]Cipher{
	{"DES-CBC3-SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", SSL_CIPHER_RSA_WITH_3DES_EDE_CBC_SHA, kRSA, aRSADecrypt, tripleDES, macSHA1, prfDefault},
	{"AES128-SHA", "TLS_RSA_WITH_AES_128_CBC_SHA", SSL_CIPHER_RSA_WITH_AES_128_CBC_SHA, kRSA, aRSADecrypt, aes128CBC, macSHA1, prfDefault},
	{"AES256-SHA", "TLS_RSA_WITH_AES_256_CBC_SHA", SSL_CIPHER_RSA_WITH_AES_256_CBC_SHA, kRSA, aRSADecrypt, aes256CBC, macSHA1, prfDefault},
	{"PSK-AES128-CBC-SHA", "TLS_PSK_WITH_AES_128_CBC_SHA", SSL_CIPHER_PSK_WITH_AES_128_CBC_SHA, kPSK, aPSK, aes128CBC, macSHA1, prfDefault},
	{"PSK-AES256-CBC-SHA", "TLS_PSK_WITH_AES_256_CBC_SHA", SSL_CIPHER_PSK_WITH_AES_256_CBC_SHA, kPSK, aPSK, aes256CBC, macSHA1, prfDefault},
	{"AES128-GCM-SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256", SSL_CIPHER_RSA_WITH_AES_128_GCM_SHA256, kRSA, aRSADecrypt, aes128GCM, macAEAD, prfSHA256},
	{"AES256-GCM-SHA384", "TLS_RSA_WITH_AES_256_GCM_SHA384", SSL_CIPHER_RSA_WITH_AES_256_GCM_SHA384, kRSA, aRSADecrypt, aes256GCM, macAEAD, prfSHA384},
	{"TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", SSL_CIPHER_AES_128_GCM_SHA256, kGeneric, aGeneric, aes128GCM, macAEAD, prfSHA256},
	{"TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384", SSL_CIPHER_AES_256_GCM_SHA384, kGeneric, aGeneric, aes256GCM, macAEAD, prfSHA384},
	{"TLS_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256", SSL_CIPHER_CHACHA20_POLY1305_SHA256, kGeneric, aGeneric, chacha20Poly1305, macAEAD, prfSHA256},
	{"ECDHE-ECDSA-AES128-SHA", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", SSL_CIPHER_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, kECDHE, aECDSA, aes128CBC, macSHA1, prfDefault},
	{"ECDHE-ECDSA-AES256-SHA", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", SSL_CIPHER_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, kECDHE, aECDSA, aes256CBC, macSHA1, prfDefault},
	{"ECDHE-RSA-AES128-SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", SSL_CIPHER_ECDHE_RSA_WITH_AES_128_CBC_SHA, kECDHE, aRSASign, aes128CBC, macSHA1, prfDefault},
	{"ECDHE-RSA-AES256-SHA", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", SSL_CIPHER_ECDHE_RSA_WITH_AES_256_CBC_SHA, kECDHE, aRSASign, aes256CBC, macSHA1, prfDefault},
	{"ECDHE-ECDSA-AES128-SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", SSL_CIPHER_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, kECDHE, aECDSA, aes128CBC, macSHA256, prfSHA256},
	{"ECDHE-RSA-AES128-SHA256", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", SSL_CIPHER_ECDHE_RSA_WITH_AES_128_CBC_SHA256, kECDHE, aRSASign, aes128CBC, macSHA256, prfSHA256},
	{"ECDHE-ECDSA-AES128-GCM-SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", SSL_CIPHER_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, kECDHE, aECDSA, aes128GCM, macAEAD, prfSHA256},
	{"ECDHE-ECDSA-AES256-GCM-SHA384", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", SSL_CIPHER_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, kECDHE, aECDSA, aes256GCM, macAEAD, prfSHA384},
	{"ECDHE-RSA-AES128-GCM-SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", SSL_CIPHER_ECDHE_RSA_WITH_AES_128_GCM_SHA256, kECDHE, aRSASign, aes128GCM, macAEAD, prfSHA256},
	{"ECDHE-RSA-AES256-GCM-SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", SSL_CIPHER_ECDHE_RSA_WITH_AES_256_GCM_SHA384, kECDHE, aRSASign, aes256GCM, macAEAD, prfSHA384},
	{"ECDHE-PSK-AES128-CBC-SHA", "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA", SSL_CIPHER_ECDHE_PSK_WITH_AES_128_CBC_SHA, kECDHE, aPSK, aes128CBC, macSHA1, prfDefault},
	{"ECDHE-PSK-AES256-CBC-SHA", "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA", SSL_CIPHER_ECDHE_PSK_WITH_AES_256_CBC_SHA, kECDHE, aPSK, aes256CBC, macSHA1, prfDefault},
	{"ECDHE-RSA-CHACHA20-POLY1305", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", SSL_CIPHER_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, kECDHE, aRSASign, chacha20Poly1305, macAEAD, prfSHA256},
	{"ECDHE-ECDSA-CHACHA20-POLY1305", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", SSL_CIPHER_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, kECDHE, aECDSA, chacha20Poly1305, macAEAD, prfSHA256},
	{"ECDHE-PSK-CHACHA20-POLY1305", "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", SSL_CIPHER_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256, kECDHE, aPSK, chacha20Poly1305, macAEAD, prfSHA256},
}

// TLS 1.0 implicit IVs, 3DES and CBC-SHA256 are outside the client cipher list.
func (c *Cipher) getEVPAEAD(version uint16) (algorithm *aead.Algorithm, macSecretLen, fixedIVLen int) {
	if c == nil || !methodSupportsVersion(version) || version < c.minVersion() || version > c.maxVersion() {
		return nil, 0, 0
	}

	if c.algorithmMAC == macAEAD {
		if c.algorithmEnc == aes128GCM {
			if version < TLS13 {
				algorithm = aead.AES128GCMTLS12()
			} else {
				algorithm = aead.AES128GCMTLS13()
			}
			fixedIVLen = 4
		} else if c.algorithmEnc == aes256GCM {
			if version < TLS13 {
				algorithm = aead.AES256GCMTLS12()
			} else {
				algorithm = aead.AES256GCMTLS13()
			}
			fixedIVLen = 4
		} else if c.algorithmEnc == chacha20Poly1305 {
			algorithm = aead.ChaCha20Poly1305()
			fixedIVLen = 12
		} else {
			return nil, 0, 0
		}
		if version >= TLS13 {
			fixedIVLen = algorithm.NonceLength()
		}
	} else if c.algorithmMAC == macSHA1 {
		if c.algorithmEnc == aes128CBC {
			algorithm = aead.AES128CBCSHA1TLS()
		} else if c.algorithmEnc == aes256CBC {
			algorithm = aead.AES256CBCSHA1TLS()
		} else {
			return nil, 0, 0
		}
		macSecretLen = sha1.Size
	} else {
		return nil, 0, 0
	}
	return algorithm, macSecretLen, fixedIVLen
}

// ssl_get_handshake_digest resolves the default PRF for TLS 1.2 and later.
func (c *Cipher) handshakeDigest() *digest.MD {
	if c.algorithmPRF == prfDefault {
		return digest.SHA256()
	}
	return c.HandshakeDigest()
}

// HandshakeDigest is SSL_CIPHER_get_handshake_digest for the explicit
// PRFs used by TLS 1.3. The legacy MD5/SHA-1 digest is not supported.
func (c *Cipher) HandshakeDigest() *digest.MD {
	switch c.algorithmPRF {
	case prfSHA256:
		return digest.SHA256()
	case prfSHA384:
		return digest.SHA384()
	default:
		return nil
	}
}

func cipherAuthMaskForKey(key *evp.PKey, signOK bool) authType {
	switch key.ID() {
	case evp.KeyRSA:
		if signOK {
			return aRSASign | aRSADecrypt
		}
		return aRSADecrypt
	case evp.KeyEC, evp.KeyEd25519:
		if signOK {
			return aECDSA
		}
	}
	return 0
}

func (c *Cipher) usesCertificateAuth() bool       { return c.algorithmAuth&aCert != 0 }
func (c *Cipher) requiresServerKeyExchange() bool { return c.algorithmMKey&kECDHE != 0 }

func cipherIDCmp(a, b *Cipher) int {
	if a.protocolID > b.protocolID {
		return 1
	}
	if a.protocolID < b.protocolID {
		return -1
	}
	return 0
}

// GetCipherByValue returns the read-only cipher entry for a protocol ID.
func GetCipherByValue(value uint16) *Cipher {
	c := Cipher{protocolID: value}
	i, found := sort.Find(len(ciphers), func(i int) int {
		return cipherIDCmp(&c, &ciphers[i])
	})
	if !found {
		return nil
	}
	return &ciphers[i]
}

// ID includes the historical SSL 3 prefix. ProtocolID is the wire value.
func (c *Cipher) ID() uint32 { return uint32(c.protocolID) | 0x03000000 }

func (c *Cipher) ProtocolID() uint16 { return c.protocolID }

func (c *Cipher) IsAEAD() bool { return c.algorithmMAC&macAEAD != 0 }

// Key exchange NIDs from include/openssl/nid.h.
const (
	NIDKXRSA   = 951
	nidKXECDHE = 952
	nidKXPSK   = 953
	nidKXAny   = 957
)

func (c *Cipher) KeyExchangeNID() int {
	switch c.algorithmMKey {
	case kRSA:
		return NIDKXRSA
	case kECDHE:
		return nidKXECDHE
	case kPSK:
		return nidKXPSK
	case kGeneric:
		return nidKXAny
	}
	return 0
}

func (c *Cipher) minVersion() uint16 {
	if c.algorithmMKey == kGeneric || c.algorithmAuth == aGeneric {
		return TLS13
	}
	if c.algorithmPRF != prfDefault {
		return TLS12
	}
	return ssl3Version
}

func (c *Cipher) maxVersion() uint16 {
	if c.algorithmMKey == kGeneric || c.algorithmAuth == aGeneric {
		return TLS13
	}
	return TLS12
}

func (c *Cipher) bits() int {
	if c == nil {
		return 0
	}
	switch c.algorithmEnc {
	case aes128CBC, aes128GCM:
		return 128
	case aes256CBC, aes256GCM, chacha20Poly1305:
		return 256
	case tripleDES:
		return 112
	}
	return 0
}
