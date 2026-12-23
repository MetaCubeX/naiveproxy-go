// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Copyright 2005 Nokia. All rights reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of ssl/ssl_cipher.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"crypto/sha1"
	"errors"
	"sort"
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/mem"
)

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

type cipherRule int

const (
	cipherAdd cipherRule = iota + 1
	cipherKill
	cipherDelete
	cipherOrder
	cipherSpecial
)

type cipherOrderEntry struct {
	cipher          *Cipher
	active, inGroup bool
	next, prev      *cipherOrderEntry
}

type cipherAlias struct {
	name              string
	algorithmMKey     keyExchange
	algorithmAuth     authType
	algorithmEnc      cipherType
	algorithmMAC      cipherMAC
	minVersion        uint16
	includeDeprecated bool
}

const (
	anyMKey = ^keyExchange(0)
	anyAuth = ^authType(0)
	anyEnc  = ^cipherType(0)
	anyMAC  = ^cipherMAC(0)
)

var cipherAliases = [...]cipherAlias{
	{"ALL", anyMKey, anyAuth, anyEnc, anyMAC, 0, false},
	{"kRSA", kRSA, anyAuth, anyEnc, anyMAC, 0, false},
	{"kECDHE", kECDHE, anyAuth, anyEnc, anyMAC, 0, false},
	{"kEECDH", kECDHE, anyAuth, anyEnc, anyMAC, 0, false},
	{"ECDH", kECDHE, anyAuth, anyEnc, anyMAC, 0, false},
	{"kPSK", kPSK, anyAuth, anyEnc, anyMAC, 0, false},
	{"aRSA", anyMKey, aRSASign | aRSADecrypt, anyEnc, anyMAC, 0, false},
	{"aECDSA", anyMKey, aECDSA, anyEnc, anyMAC, 0, false},
	{"ECDSA", anyMKey, aECDSA, anyEnc, anyMAC, 0, false},
	{"aPSK", anyMKey, aPSK, anyEnc, anyMAC, 0, false},
	{"ECDHE", kECDHE, anyAuth, anyEnc, anyMAC, 0, false},
	{"EECDH", kECDHE, anyAuth, anyEnc, anyMAC, 0, false},
	{"RSA", kRSA, aRSASign | aRSADecrypt, anyEnc, anyMAC, 0, false},
	{"PSK", kPSK, aPSK, anyEnc, anyMAC, 0, false},
	{"3DES", anyMKey, anyAuth, tripleDES, anyMAC, 0, true},
	{"AES128", anyMKey, anyAuth, aes128CBC | aes128GCM, anyMAC, 0, false},
	{"AES256", anyMKey, anyAuth, aes256CBC | aes256GCM, anyMAC, 0, false},
	{"AES", anyMKey, anyAuth, aesAll, anyMAC, 0, false},
	{"AESGCM", anyMKey, anyAuth, aes128GCM | aes256GCM, anyMAC, 0, false},
	{"CHACHA20", anyMKey, anyAuth, chacha20Poly1305, anyMAC, 0, false},
	{"SHA1", anyMKey, anyAuth, anyEnc, macSHA1, 0, false},
	{"SHA", anyMKey, anyAuth, anyEnc, macSHA1, 0, false},
	{"SSLv3", anyMKey, anyAuth, anyEnc, anyMAC, ssl3Version, false},
	{"TLSv1", anyMKey, anyAuth, anyEnc, anyMAC, ssl3Version, false},
	{"TLSv1.2", anyMKey, anyAuth, anyEnc, anyMAC, TLS12, false},
	{"HIGH", anyMKey, anyAuth, anyEnc, anyMAC, 0, false},
	{"FIPS", anyMKey, anyAuth, anyEnc, anyMAC, 0, false},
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
	switch c.algorithmPRF {
	case prfDefault:
		return digest.SHA256()
	case prfSHA256:
		return digest.SHA256()
	case prfSHA384:
		return digest.SHA384()
	default:
		return nil
	}
}

func isCipherListSeparator(ch byte, strict bool) bool {
	if ch == ':' {
		return true
	}
	return !strict && (ch == ' ' || ch == ';' || ch == ',')
}

type cipherOrderList struct {
	head, tail *cipherOrderEntry
}

func (order *cipherOrderList) appendTail(curr *cipherOrderEntry) {
	if curr == order.tail {
		return
	}
	if curr == order.head {
		order.head = curr.next
	}
	if curr.prev != nil {
		curr.prev.next = curr.next
	}
	if curr.next != nil {
		curr.next.prev = curr.prev
	}
	order.tail.next = curr
	curr.prev = order.tail
	curr.next = nil
	order.tail = curr
}

func (order *cipherOrderList) appendHead(curr *cipherOrderEntry) {
	if curr == order.head {
		return
	}
	if curr == order.tail {
		order.tail = curr.prev
	}
	if curr.next != nil {
		curr.next.prev = curr.prev
	}
	if curr.prev != nil {
		curr.prev.next = curr.next
	}
	order.head.prev = curr
	curr.next = order.head
	curr.prev = nil
	order.head = curr
}

func (list *cipherPreferenceList) init(ciphers []*Cipher, inGroupFlags []bool) bool {
	if len(ciphers) != len(inGroupFlags) {
		return false
	}
	if len(inGroupFlags) > 0 && inGroupFlags[len(inGroupFlags)-1] {
		return false
	}
	list.ciphers = ciphers
	list.inGroupFlags = inGroupFlags
	return true
}

func (list *cipherPreferenceList) initIDs(cipherIDs []uint16, inGroupFlags []bool) bool {
	if len(cipherIDs) != len(inGroupFlags) {
		return false
	}
	ciphers := make([]*Cipher, 0, len(cipherIDs))
	for _, cipherID := range cipherIDs {
		cipher := GetCipherByValue(cipherID)
		if cipher == nil {
			return false
		}
		ciphers = append(ciphers, cipher)
	}
	flags := append([]bool(nil), inGroupFlags...)
	return list.init(ciphers, flags)
}

func (list *cipherPreferenceList) copyFrom(other *cipherPreferenceList) bool {
	ciphers := append([]*Cipher(nil), other.ciphers...)
	flags := append([]bool(nil), other.inGroupFlags...)
	return list.init(ciphers, flags)
}

func (list *cipherPreferenceList) contains(cipherID uint16) bool {
	for _, cipher := range list.ciphers {
		if cipher.protocolID == cipherID {
			return true
		}
	}
	return false
}

func (c *Cipher) isDeprecated() bool {
	return c.protocolID == SSL_CIPHER_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 ||
		c.protocolID == SSL_CIPHER_ECDHE_RSA_WITH_AES_128_CBC_SHA256 ||
		c.algorithmEnc == tripleDES
}

func (order *cipherOrderList) applyRule(cipherID uint16, alias *cipherAlias, rule cipherRule, strengthBits int, inGroup bool) {
	if cipherID == 0 && strengthBits == -1 && alias.minVersion == 0 &&
		(alias.algorithmMKey == 0 || alias.algorithmAuth == 0 || alias.algorithmEnc == 0 || alias.algorithmMAC == 0) {
		return
	}
	reverse := rule == cipherDelete
	next, last := order.head, order.tail
	if reverse {
		next, last = order.tail, order.head
	}
	var curr *cipherOrderEntry
	for curr != last {
		curr = next
		if curr == nil {
			break
		}
		if reverse {
			next = curr.prev
		} else {
			next = curr.next
		}
		cp := curr.cipher
		if cipherID != 0 {
			if cipherID != cp.protocolID {
				continue
			}
		} else if strengthBits >= 0 {
			if strengthBits != cp.bits() {
				continue
			}
		} else if alias.algorithmMKey&cp.algorithmMKey == 0 ||
			alias.algorithmAuth&cp.algorithmAuth == 0 ||
			alias.algorithmEnc&cp.algorithmEnc == 0 ||
			alias.algorithmMAC&cp.algorithmMAC == 0 ||
			(alias.minVersion != 0 && cp.minVersion() != alias.minVersion) ||
			(!alias.includeDeprecated && cp.isDeprecated()) {
			continue
		}
		switch rule {
		case cipherAdd:
			if !curr.active {
				order.appendTail(curr)
				curr.active = true
				curr.inGroup = inGroup
			}
		case cipherOrder:
			if curr.active {
				order.appendTail(curr)
				curr.inGroup = false
			}
		case cipherDelete:
			if curr.active {
				order.appendHead(curr)
				curr.active = false
				curr.inGroup = false
			}
		case cipherKill:
			if order.head == curr {
				order.head = curr.next
			} else {
				curr.prev.next = curr.next
			}
			if order.tail == curr {
				order.tail = curr.prev
			}
			curr.active = false
			if curr.next != nil {
				curr.next.prev = curr.prev
			}
			if curr.prev != nil {
				curr.prev.next = curr.next
			}
			curr.next, curr.prev = nil, nil
		}
	}
}

func (order *cipherOrderList) strengthSort() {
	maxStrengthBits := 0
	for curr := order.head; curr != nil; curr = curr.next {
		if curr.active && curr.cipher.bits() > maxStrengthBits {
			maxStrengthBits = curr.cipher.bits()
		}
	}
	numberUses := make([]int, maxStrengthBits+1)
	for curr := order.head; curr != nil; curr = curr.next {
		if curr.active {
			numberUses[curr.cipher.bits()]++
		}
	}
	for i := maxStrengthBits; i >= 0; i-- {
		if numberUses[i] != 0 {
			order.applyRule(0, nil, cipherOrder, i, false)
		}
	}
}

func (order *cipherOrderList) processRuleString(rules string, strict bool) error {
	inGroup, hasGroup := false, false
	i := 0
	peek := func() byte {
		if i == len(rules) {
			return 0
		}
		return rules[i]
	}
	for {
		ch := peek()
		if ch == 0 {
			break
		}
		rule := cipherAdd
		if inGroup {
			if ch == ']' {
				if order.tail != nil {
					order.tail.inGroup = false
				}
				inGroup = false
				i++
				continue
			}
			if ch == '|' {
				i++
				continue
			}
			if !mem.IsAlnum(ch) {
				return SSL_R_UNEXPECTED_OPERATOR_IN_GROUP
			}
		} else {
			switch ch {
			case '-':
				rule = cipherDelete
				i++
			case '+':
				rule = cipherOrder
				i++
			case '!':
				rule = cipherKill
				i++
			case '@':
				rule = cipherSpecial
				i++
			case '[':
				inGroup, hasGroup = true, true
				i++
				continue
			}
		}
		if hasGroup && rule != cipherAdd {
			return SSL_R_MIXED_SPECIAL_OPERATOR_WITH_GROUPS
		}
		if isCipherListSeparator(ch, strict) {
			i++
			continue
		}
		multi := false
		var cipherID uint16
		alias := cipherAlias{algorithmMKey: anyMKey, algorithmAuth: anyAuth, algorithmEnc: anyEnc, algorithmMAC: anyMAC}
		skipRule := false
		alias.includeDeprecated = rule != cipherAdd
		var token string
		for {
			ch = peek()
			start := i
			for mem.IsAlnum(ch) || ch == '-' || ch == '.' || ch == '_' {
				i++
				ch = peek()
			}
			token = rules[start:i]
			if len(token) == 0 {
				return SSL_R_INVALID_COMMAND
			}
			if rule == cipherSpecial {
				break
			}
			if !multi && ch != '+' {
				for i := range ciphers {
					cipher := &ciphers[i]
					if cipher.name == token || cipher.standardName == token {
						cipherID = cipher.protocolID
						break
					}
				}
			}
			if cipherID == 0 {
				found := false
				for _, a := range cipherAliases {
					if a.name != token {
						continue
					}
					alias.algorithmMKey &= a.algorithmMKey
					alias.algorithmAuth &= a.algorithmAuth
					alias.algorithmEnc &= a.algorithmEnc
					alias.algorithmMAC &= a.algorithmMAC
					alias.includeDeprecated = alias.includeDeprecated || a.includeDeprecated
					if alias.minVersion != 0 && alias.minVersion != a.minVersion {
						skipRule = true
					} else {
						alias.minVersion = a.minVersion
					}
					found = true
					break
				}
				if !found {
					skipRule = true
					if strict {
						return SSL_R_INVALID_COMMAND
					}
				}
			}
			if ch != '+' {
				break
			}
			i++
			multi = true
		}
		if rule == cipherSpecial {
			if token != "STRENGTH" {
				return SSL_R_INVALID_COMMAND
			}
			order.strengthSort()
			for peek() != 0 && !isCipherListSeparator(peek(), strict) {
				i++
			}
		} else if !skipRule {
			order.applyRule(cipherID, &alias, rule, -1, inGroup)
		}
	}
	if inGroup {
		return SSL_R_INVALID_COMMAND
	}
	return nil
}

const defaultCipherList = "ALL"

func createCipherList(outCipherList *cipherPreferenceList, ruleStr string, hasAESHW, strict bool) error {
	if outCipherList == nil {
		return errors.New("TLS: missing cipher list output")
	}
	aesCiphers := [...]uint16{
		SSL_CIPHER_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		SSL_CIPHER_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		SSL_CIPHER_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		SSL_CIPHER_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	}
	chaChaCiphers := [...]uint16{
		SSL_CIPHER_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		SSL_CIPHER_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		SSL_CIPHER_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
	}
	legacyCiphers := [...]uint16{
		SSL_CIPHER_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		SSL_CIPHER_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		SSL_CIPHER_ECDHE_PSK_WITH_AES_128_CBC_SHA,
		SSL_CIPHER_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
		SSL_CIPHER_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		SSL_CIPHER_ECDHE_PSK_WITH_AES_256_CBC_SHA,
		SSL_CIPHER_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
		SSL_CIPHER_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
		SSL_CIPHER_RSA_WITH_AES_128_GCM_SHA256,
		SSL_CIPHER_RSA_WITH_AES_256_GCM_SHA384,
		SSL_CIPHER_RSA_WITH_AES_128_CBC_SHA,
		SSL_CIPHER_PSK_WITH_AES_128_CBC_SHA,
		SSL_CIPHER_RSA_WITH_AES_256_CBC_SHA,
		SSL_CIPHER_PSK_WITH_AES_256_CBC_SHA,
		SSL_CIPHER_RSA_WITH_3DES_EDE_CBC_SHA,
	}

	var coList [len(aesCiphers) + len(chaChaCiphers) + len(legacyCiphers)]cipherOrderEntry
	for i := range coList {
		if i+1 < len(coList) {
			coList[i].next = &coList[i+1]
		}
		if i != 0 {
			coList[i].prev = &coList[i-1]
		}
	}
	order := cipherOrderList{&coList[0], &coList[len(coList)-1]}

	num := 0
	if hasAESHW {
		for _, id := range aesCiphers {
			coList[num].cipher = GetCipherByValue(id)
			num++
		}
	}
	for _, id := range chaChaCiphers {
		coList[num].cipher = GetCipherByValue(id)
		num++
	}
	if !hasAESHW {
		for _, id := range aesCiphers {
			coList[num].cipher = GetCipherByValue(id)
			num++
		}
	}
	for _, id := range legacyCiphers {
		coList[num].cipher = GetCipherByValue(id)
		num++
	}

	ruleP := ruleStr
	if strings.HasPrefix(ruleStr, "DEFAULT") {
		if err := order.processRuleString(defaultCipherList, strict); err != nil {
			return err
		}
		ruleP = ruleP[7:]
		if len(ruleP) > 0 && ruleP[0] == ':' {
			ruleP = ruleP[1:]
		}
	}
	if len(ruleP) > 0 {
		if err := order.processRuleString(ruleP, strict); err != nil {
			return err
		}
	}

	cipherStack := make([]*Cipher, 0, len(coList))
	inGroupFlags := make([]bool, 0, len(coList))
	for curr := order.head; curr != nil; curr = curr.next {
		if curr.active {
			cipherStack = append(cipherStack, curr.cipher)
			inGroupFlags = append(inGroupFlags, curr.inGroup)
		}
	}

	if !outCipherList.init(cipherStack, inGroupFlags) {
		return ERR_R_INTERNAL_ERROR
	}
	if len(outCipherList.ciphers) == 0 {
		return SSL_R_NO_CIPHER_MATCH
	}
	return nil
}

func createDefaultTLS13CipherList(outCipherList *cipherPreferenceList, hasAESHW bool) bool {
	ciphersAESHardware := []uint16{
		SSL_CIPHER_AES_128_GCM_SHA256,
		SSL_CIPHER_AES_256_GCM_SHA384,
		SSL_CIPHER_CHACHA20_POLY1305_SHA256,
	}
	inGroupFlagsAESHardware := []bool{true, true, false}
	ciphersNoAESHardware := []uint16{
		SSL_CIPHER_CHACHA20_POLY1305_SHA256,
		SSL_CIPHER_AES_128_GCM_SHA256,
		SSL_CIPHER_AES_256_GCM_SHA384,
	}
	inGroupFlagsNoAESHardware := []bool{false, true, false}

	ciphers, inGroupFlags := ciphersAESHardware, inGroupFlagsAESHardware
	if !hasAESHW {
		ciphers, inGroupFlags = ciphersNoAESHardware, inGroupFlagsNoAESHardware
	}
	*outCipherList = cipherPreferenceList{}
	return outCipherList.initIDs(ciphers, inGroupFlags)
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
