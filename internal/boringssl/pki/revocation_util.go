// Copyright 2019 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/revocation_util.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import "github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"

const (
	minValidTime int64 = -62167219200 // 0000-01-01 00:00:00 UTC
	maxValidTime int64 = 253402300799 // 9999-12-31 23:59:59 UTC
)

func CheckRevocationDateValid(thisUpdate der.GeneralizedTime, nextUpdate *der.GeneralizedTime,
	verifyTimeEpochSeconds int64, maxAgeSeconds *int64) bool {
	if verifyTimeEpochSeconds > maxValidTime ||
		verifyTimeEpochSeconds < minValidTime ||
		(maxAgeSeconds != nil && (*maxAgeSeconds > maxValidTime || *maxAgeSeconds < 0)) {
		return false
	}
	var verifyTime der.GeneralizedTime
	if !der.EncodePosixTimeAsGeneralizedTime(verifyTimeEpochSeconds, &verifyTime) {
		return false
	}

	if thisUpdate.Greater(verifyTime) {
		return false
	}
	if nextUpdate != nil && nextUpdate.LessEqual(verifyTime) {
		return false
	}
	if maxAgeSeconds != nil {
		var earliestThisUpdate der.GeneralizedTime
		if !der.EncodePosixTimeAsGeneralizedTime(verifyTimeEpochSeconds-*maxAgeSeconds, &earliestThisUpdate) {
			return false
		}
		if thisUpdate.Less(earliestThisUpdate) {
			return false
		}
	}
	return true
}
