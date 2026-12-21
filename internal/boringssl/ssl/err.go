// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of include/openssl/err.h and crypto/err/err.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"sort"
	"strings"
)

func errPack(lib, reason uint32) uint32 {
	return (lib&0xff)<<24 | reason&0xfff
}

func errGetLib(packed uint32) uint32 {
	return packed >> 24 & 0xff
}

func errGetReason(packed uint32) Reason {
	return Reason(packed & 0xfff)
}

// err_string_cmp ignores the low 15 bits, which hold the string offset.
func errStringCmp(a, b uint32) int {
	aKey := a >> 15
	bKey := b >> 15
	if aKey < bKey {
		return -1
	}
	if aKey > bKey {
		return 1
	}
	return 0
}

func errStringLookup(lib, key uint32, values []uint32, data string) string {
	if lib >= 1<<6 || key >= 1<<11 {
		return ""
	}
	searchKey := lib<<26 | key<<15
	i, found := sort.Find(len(values), func(i int) int {
		return errStringCmp(searchKey, values[i])
	})
	if !found {
		return ""
	}
	s := data[values[i]&0x7fff:]
	return s[:strings.IndexByte(s, 0)]
}

// errReasonErrorString implements err_reason_error_string with symbol set.
// This client only links the library-specific reasons for SSL.
func errReasonErrorString(packed uint32) string {
	lib := errGetLib(packed)
	reason := errGetReason(packed)
	if lib == ERR_LIB_SYS {
		return ""
	}
	if reason < Reason(len(libraryReasonSymbols)) {
		return libraryReasonSymbols[reason]
	}
	if reason < 100 {
		switch reason {
		case ERR_R_MALLOC_FAILURE:
			return "MALLOC_FAILURE"
		case ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED:
			return "SHOULD_NOT_HAVE_BEEN_CALLED"
		case ERR_R_PASSED_NULL_PARAMETER:
			return "PASSED_NULL_PARAMETER"
		case ERR_R_INTERNAL_ERROR:
			return "INTERNAL_ERROR"
		case ERR_R_OVERFLOW:
			return "OVERFLOW"
		default:
			return ""
		}
	}
	return errStringLookup(lib, uint32(reason), sslReasonValues[:], sslReasonStringData)
}

func errReasonSymbolName(packed uint32) string {
	return errReasonErrorString(packed)
}

func (reason Reason) Error() string {
	// Check before ERR_PACK so invalid Go values cannot alias a real reason.
	if reason < 0 || reason >= 1<<12 {
		return ""
	}
	return errReasonSymbolName(errPack(ERR_LIB_SSL, uint32(reason)))
}
