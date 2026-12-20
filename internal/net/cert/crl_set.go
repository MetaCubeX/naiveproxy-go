// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/crl_set.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"sort"
	"time"
)

//go:embed SPKIBlockList.bin
var blockedSPKIs []byte

//go:embed KnownInterceptionList.bin
var knownInterception []byte

type crlSetResult int

const (
	crlRevoked crlSetResult = iota
	crlUnknown
	crlGood
)

type crlSet struct {
	notAfter                             uint64
	crls                                 map[[32]byte][][]byte
	blockedSPKIs, knownInterceptionSPKIs []byte
	limitedSubjects                      map[[32]byte][][32]byte
}

// CRLSet::BuiltinCRLSet parses an empty sequence-zero set augmented
// with the two lists from the compiled root-store data.
var builtinCRLSet = crlSet{
	blockedSPKIs:           blockedSPKIs,
	knownInterceptionSPKIs: knownInterception,
}

func inHashList(raw []byte, hash [32]byte) bool {
	i := sort.Search(len(raw)/32, func(i int) bool {
		return bytes.Compare(raw[i*32:(i+1)*32], hash[:]) >= 0
	})
	return i < len(raw)/32 && bytes.Equal(raw[i*32:(i+1)*32], hash[:])
}

func (s *crlSet) checkSPKI(hash [32]byte) crlSetResult {
	if inHashList(s.blockedSPKIs, hash) {
		return crlRevoked
	}
	return crlGood
}

func (s *crlSet) checkSubject(encodedSubject []byte, hash [32]byte) crlSetResult {
	digest := sha256.Sum256(encodedSubject)
	allowed, ok := s.limitedSubjects[digest]
	if !ok {
		return crlGood
	}
	for _, key := range allowed {
		if key == hash {
			return crlGood
		}
	}
	return crlRevoked
}

func (s *crlSet) checkSerial(serial []byte, issuerHash [32]byte) crlSetResult {
	if len(serial) > 0 && serial[0]&0x80 != 0 {
		return crlUnknown
	}
	for len(serial) > 1 && serial[0] == 0 {
		serial = serial[1:]
	}
	serials, ok := s.crls[issuerHash]
	if !ok {
		return crlUnknown
	}
	for _, issuerSerial := range serials {
		if bytes.Equal(issuerSerial, serial) {
			return crlRevoked
		}
	}
	return crlGood
}

func (s *crlSet) isKnownInterceptionKey(hash [32]byte) bool {
	return inHashList(s.knownInterceptionSPKIs, hash)
}

func (s *crlSet) isExpired() bool {
	if s.notAfter == 0 {
		return false
	}
	now := uint64(time.Now().Unix())
	return now > s.notAfter
}
