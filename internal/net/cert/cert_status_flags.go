// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/cert_status_flags.{h,cc} in NaiveProxy v154.0.8037.49-5.

package cert

import "github.com/metacubex/naiveproxy-go/internal/net/base"

type CertStatus uint32

const CERT_STATUS_ALL_ERRORS CertStatus = 0xff00ffff

func IsCertStatusError(status CertStatus) bool { return status&CERT_STATUS_ALL_ERRORS != 0 }

func MapCertStatusToNetError(status CertStatus) base.NetError {
	if status&CERT_STATUS_INVALID != 0 {
		return base.ERR_CERT_INVALID
	}
	if status&CERT_STATUS_PINNED_KEY_MISSING != 0 {
		return base.ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN
	}
	if status&CERT_STATUS_KNOWN_INTERCEPTION_BLOCKED != 0 {
		return base.ERR_CERT_KNOWN_INTERCEPTION_BLOCKED
	}
	if status&CERT_STATUS_REVOKED != 0 {
		return base.ERR_CERT_REVOKED
	}
	if status&CERT_STATUS_AUTHORITY_INVALID != 0 && status&CERT_STATUS_SELF_SIGNED_LOCAL_NETWORK == 0 {
		return base.ERR_CERT_AUTHORITY_INVALID
	}
	if status&CERT_STATUS_COMMON_NAME_INVALID != 0 {
		return base.ERR_CERT_COMMON_NAME_INVALID
	}
	if status&CERT_STATUS_SELF_SIGNED_LOCAL_NETWORK != 0 {
		return base.ERR_CERT_SELF_SIGNED_LOCAL_NETWORK
	}
	if status&CERT_STATUS_CERTIFICATE_TRANSPARENCY_REQUIRED != 0 {
		return base.ERR_CERTIFICATE_TRANSPARENCY_REQUIRED
	}
	if status&CERT_STATUS_NAME_CONSTRAINT_VIOLATION != 0 {
		return base.ERR_CERT_NAME_CONSTRAINT_VIOLATION
	}
	if status&CERT_STATUS_WEAK_SIGNATURE_ALGORITHM != 0 {
		return base.ERR_CERT_WEAK_SIGNATURE_ALGORITHM
	}
	if status&CERT_STATUS_WEAK_KEY != 0 {
		return base.ERR_CERT_WEAK_KEY
	}
	if status&CERT_STATUS_DATE_INVALID != 0 {
		return base.ERR_CERT_DATE_INVALID
	}
	if status&CERT_STATUS_VALIDITY_TOO_LONG != 0 {
		return base.ERR_CERT_VALIDITY_TOO_LONG
	}
	if status&CERT_STATUS_NON_UNIQUE_NAME != 0 {
		return base.ERR_CERT_NON_UNIQUE_NAME
	}
	if status&CERT_STATUS_UNABLE_TO_CHECK_REVOCATION != 0 {
		return base.ERR_CERT_UNABLE_TO_CHECK_REVOCATION
	}
	if status&CERT_STATUS_NO_REVOCATION_MECHANISM != 0 {
		return base.ERR_CERT_NO_REVOCATION_MECHANISM
	}
	panic("MapCertStatusToNetError: missing recognized certificate error")
}
