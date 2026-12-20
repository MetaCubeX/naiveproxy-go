// Copyright 2023 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/ip_util.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import "github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"

const (
	IPv4AddressSize = 4
	IPv6AddressSize = 16
)

func IsValidNetmask(mask der.Input) bool {
	if len(mask) != IPv4AddressSize && len(mask) != IPv6AddressSize {
		return false
	}
	for i, b := range mask {
		if b != 255 {
			inv := ^b
			if inv&(inv+1) != 0 {
				return false
			}
			for j := i + 1; j < len(mask); j++ {
				if mask[j] != 0 {
					return false
				}
			}
			return true
		}
	}
	return true
}

func IPAddressMatchesWithNetmask(a, b, mask der.Input) bool {
	if len(a) != len(b) || len(a) != len(mask) {
		return false
	}
	for i := range a {
		if a[i]&mask[i] != b[i]&mask[i] {
			return false
		}
	}
	return true
}
