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

type cipherSuite struct {
	name, standardName string
	id                 uint16
	mkey               keyExchange
	auth               authType
	enc                cipherType
	mac                cipherMAC
	prf                handshakeMAC
}

// kCiphers is ordered by wire ID for SSL_get_cipher_by_value. Chromium's
// strict cipher command operates on the full list before sending ClientHello.
var ciphers = [...]cipherSuite{
	{"DES-CBC3-SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x000a, kRSA, aRSADecrypt, tripleDES, macSHA1, prfDefault},
	{"AES128-SHA", "TLS_RSA_WITH_AES_128_CBC_SHA", 0x002f, kRSA, aRSADecrypt, aes128CBC, macSHA1, prfDefault},
	{"AES256-SHA", "TLS_RSA_WITH_AES_256_CBC_SHA", 0x0035, kRSA, aRSADecrypt, aes256CBC, macSHA1, prfDefault},
	{"PSK-AES128-CBC-SHA", "TLS_PSK_WITH_AES_128_CBC_SHA", 0x008c, kPSK, aPSK, aes128CBC, macSHA1, prfDefault},
	{"PSK-AES256-CBC-SHA", "TLS_PSK_WITH_AES_256_CBC_SHA", 0x008d, kPSK, aPSK, aes256CBC, macSHA1, prfDefault},
	{"AES128-GCM-SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009c, kRSA, aRSADecrypt, aes128GCM, macAEAD, prfSHA256},
	{"AES256-GCM-SHA384", "TLS_RSA_WITH_AES_256_GCM_SHA384", 0x009d, kRSA, aRSADecrypt, aes256GCM, macAEAD, prfSHA384},
	{"TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", 0x1301, kGeneric, aGeneric, aes128GCM, macAEAD, prfSHA256},
	{"TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384", 0x1302, kGeneric, aGeneric, aes256GCM, macAEAD, prfSHA384},
	{"TLS_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256", 0x1303, kGeneric, aGeneric, chacha20Poly1305, macAEAD, prfSHA256},
	{"ECDHE-ECDSA-AES128-SHA", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xc009, kECDHE, aECDSA, aes128CBC, macSHA1, prfDefault},
	{"ECDHE-ECDSA-AES256-SHA", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", 0xc00a, kECDHE, aECDSA, aes256CBC, macSHA1, prfDefault},
	{"ECDHE-RSA-AES128-SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xc013, kECDHE, aRSASign, aes128CBC, macSHA1, prfDefault},
	{"ECDHE-RSA-AES256-SHA", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", 0xc014, kECDHE, aRSASign, aes256CBC, macSHA1, prfDefault},
	{"ECDHE-ECDSA-AES128-SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xc023, kECDHE, aECDSA, aes128CBC, macSHA256, prfSHA256},
	{"ECDHE-RSA-AES128-SHA256", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xc027, kECDHE, aRSASign, aes128CBC, macSHA256, prfSHA256},
	{"ECDHE-ECDSA-AES128-GCM-SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xc02b, kECDHE, aECDSA, aes128GCM, macAEAD, prfSHA256},
	{"ECDHE-ECDSA-AES256-GCM-SHA384", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 0xc02c, kECDHE, aECDSA, aes256GCM, macAEAD, prfSHA384},
	{"ECDHE-RSA-AES128-GCM-SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xc02f, kECDHE, aRSASign, aes128GCM, macAEAD, prfSHA256},
	{"ECDHE-RSA-AES256-GCM-SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 0xc030, kECDHE, aRSASign, aes256GCM, macAEAD, prfSHA384},
	{"ECDHE-PSK-AES128-CBC-SHA", "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA", 0xc035, kECDHE, aPSK, aes128CBC, macSHA1, prfDefault},
	{"ECDHE-PSK-AES256-CBC-SHA", "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA", 0xc036, kECDHE, aPSK, aes256CBC, macSHA1, prfDefault},
	{"ECDHE-RSA-CHACHA20-POLY1305", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xcca8, kECDHE, aRSASign, chacha20Poly1305, macAEAD, prfSHA256},
	{"ECDHE-ECDSA-CHACHA20-POLY1305", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 0xcca9, kECDHE, aECDSA, chacha20Poly1305, macAEAD, prfSHA256},
	{"ECDHE-PSK-CHACHA20-POLY1305", "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", 0xccac, kECDHE, aPSK, chacha20Poly1305, macAEAD, prfSHA256},
}

// TLS 1.0 implicit IVs, 3DES and CBC-SHA256 are outside the client cipher list.
func (c *cipherSuite) getEVPAEAD(version uint16) (algorithm *aead.Algorithm, macSecretLen, fixedIVLen int) {
	if c == nil || !methodSupportsVersion(version) || version < c.minVersion() || version > c.maxVersion() {
		return nil, 0, 0
	}

	if c.mac == macAEAD {
		if c.enc == aes128GCM {
			if version < TLS13 {
				algorithm = aead.AES128GCMTLS12()
			} else {
				algorithm = aead.AES128GCMTLS13()
			}
			fixedIVLen = 4
		} else if c.enc == aes256GCM {
			if version < TLS13 {
				algorithm = aead.AES256GCMTLS12()
			} else {
				algorithm = aead.AES256GCMTLS13()
			}
			fixedIVLen = 4
		} else if c.enc == chacha20Poly1305 {
			algorithm = aead.ChaCha20Poly1305()
			fixedIVLen = 12
		} else {
			return nil, 0, 0
		}
		if version >= TLS13 {
			fixedIVLen = algorithm.NonceLength()
		}
	} else if c.mac == macSHA1 {
		if c.enc == aes128CBC {
			algorithm = aead.AES128CBCSHA1TLS()
		} else if c.enc == aes256CBC {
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

func (c *cipherSuite) handshakeDigest() digest.NID {
	switch c.prf {
	case prfDefault, prfSHA256: // The proxy minimum is TLS 1.2.
		return digest.SHA256
	case prfSHA384:
		return digest.SHA384
	default:
		return digest.Undef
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

func (c *cipherSuite) usesCertificateAuth() bool       { return c.auth&aCert != 0 }
func (c *cipherSuite) requiresServerKeyExchange() bool { return c.mkey&kECDHE != 0 }

// GetCipherByValue returns the read-only cipher entry for a protocol ID.
func GetCipherByValue(id uint16) *cipherSuite {
	i := sort.Search(len(ciphers), func(i int) bool { return ciphers[i].id >= id })
	if i == len(ciphers) || ciphers[i].id != id {
		return nil
	}
	return &ciphers[i]
}

func (c *cipherSuite) ProtocolID() uint16 { return c.id }

func (c *cipherSuite) IsAEAD() bool { return c.mac&macAEAD != 0 }

// Key exchange NIDs from include/openssl/nid.h.
const (
	NIDKXRSA   = 951
	nidKXECDHE = 952
	nidKXPSK   = 953
	nidKXAny   = 957
)

func (c *cipherSuite) KeyExchangeNID() int {
	switch c.mkey {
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

func (c *cipherSuite) minVersion() uint16 {
	if c.mkey == kGeneric || c.auth == aGeneric {
		return TLS13
	}
	if c.prf != prfDefault {
		return TLS12
	}
	return ssl3Version
}

func (c *cipherSuite) maxVersion() uint16 {
	if c.mkey == kGeneric || c.auth == aGeneric {
		return TLS13
	}
	return TLS12
}

func (c *cipherSuite) bits() int {
	if c == nil {
		return 0
	}
	switch c.enc {
	case aes128CBC, aes128GCM:
		return 128
	case aes256CBC, aes256GCM, chacha20Poly1305:
		return 256
	case tripleDES:
		return 112
	}
	return 0
}
