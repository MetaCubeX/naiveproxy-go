package cert

import (
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

func TestCertStatusErrorPriority(t *testing.T) {
	priority := []struct {
		flag CertStatus
		code base.NetError
	}{
		{CERT_STATUS_INVALID, base.ERR_CERT_INVALID},
		{CERT_STATUS_PINNED_KEY_MISSING, base.ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN},
		{CERT_STATUS_KNOWN_INTERCEPTION_BLOCKED, base.ERR_CERT_KNOWN_INTERCEPTION_BLOCKED},
		{CERT_STATUS_REVOKED, base.ERR_CERT_REVOKED},
		{CERT_STATUS_AUTHORITY_INVALID, base.ERR_CERT_AUTHORITY_INVALID},
		{CERT_STATUS_COMMON_NAME_INVALID, base.ERR_CERT_COMMON_NAME_INVALID},
		{CERT_STATUS_SELF_SIGNED_LOCAL_NETWORK, base.ERR_CERT_SELF_SIGNED_LOCAL_NETWORK},
		{CERT_STATUS_CERTIFICATE_TRANSPARENCY_REQUIRED, base.ERR_CERTIFICATE_TRANSPARENCY_REQUIRED},
		{CERT_STATUS_NAME_CONSTRAINT_VIOLATION, base.ERR_CERT_NAME_CONSTRAINT_VIOLATION},
		{CERT_STATUS_WEAK_SIGNATURE_ALGORITHM, base.ERR_CERT_WEAK_SIGNATURE_ALGORITHM},
		{CERT_STATUS_WEAK_KEY, base.ERR_CERT_WEAK_KEY},
		{CERT_STATUS_DATE_INVALID, base.ERR_CERT_DATE_INVALID},
		{CERT_STATUS_VALIDITY_TOO_LONG, base.ERR_CERT_VALIDITY_TOO_LONG},
		{CERT_STATUS_NON_UNIQUE_NAME, base.ERR_CERT_NON_UNIQUE_NAME},
		{CERT_STATUS_UNABLE_TO_CHECK_REVOCATION, base.ERR_CERT_UNABLE_TO_CHECK_REVOCATION},
		{CERT_STATUS_NO_REVOCATION_MECHANISM, base.ERR_CERT_NO_REVOCATION_MECHANISM},
	}
	var errors CertStatus
	for _, tc := range priority {
		errors |= tc.flag
	}
	const warnings = CERT_STATUS_IS_EV | CERT_STATUS_REV_CHECKING_ENABLED | CERT_STATUS_SHA1_SIGNATURE_PRESENT | CERT_STATUS_KNOWN_INTERCEPTION_DETECTED | CERT_STATUS_IS_QWAC
	if !IsCertStatusError(errors) || IsCertStatusError(warnings) {
		t.Fatal("invalid status mask")
	}
	for bits := errors; bits != 0; bits = (bits - 1) & errors {
		eligible := bits
		if bits&CERT_STATUS_SELF_SIGNED_LOCAL_NETWORK != 0 {
			eligible &^= CERT_STATUS_AUTHORITY_INVALID
		}
		for _, tc := range priority {
			if eligible&tc.flag == 0 {
				continue
			}
			for _, status := range []CertStatus{bits, bits | warnings, bits | ^errors} {
				if got := MapCertStatusToNetError(status); got != tc.code {
					t.Fatalf("status %#x: got %v, want %v", status, got, tc.code)
				}
			}
			break
		}
	}
	// Zero, warnings alone, and historical or unassigned bits alone are
	// invalid calls. They must never be mapped to a successful verification.
	for _, bits := range []CertStatus{0, warnings, ^errors} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("unrecognized status %#x accepted", bits)
				}
			}()
			MapCertStatusToNetError(bits)
		}()
	}
}
