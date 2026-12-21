// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/ssl/openssl_ssl_util.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"context"
	"errors"
	"net"

	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

func mapOpenSSLErrorSSL(reason bssl.Reason, err error) base.NetError {
	switch reason {
	case bssl.SSL_R_READ_TIMEOUT_EXPIRED:
		return base.ERR_TIMED_OUT
	case bssl.SSL_R_UNKNOWN_CERTIFICATE_TYPE,
		bssl.SSL_R_UNKNOWN_CIPHER_TYPE,
		bssl.SSL_R_UNKNOWN_KEY_EXCHANGE_TYPE,
		bssl.SSL_R_UNKNOWN_SSL_VERSION:
		return base.ERR_NOT_IMPLEMENTED
	case bssl.SSL_R_NO_CIPHER_MATCH,
		bssl.SSL_R_NO_SHARED_CIPHER,
		bssl.SSL_R_TLSV1_ALERT_INSUFFICIENT_SECURITY,
		bssl.SSL_R_TLSV1_ALERT_PROTOCOL_VERSION,
		bssl.SSL_R_UNSUPPORTED_PROTOCOL:
		return base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH
	case bssl.SSL_R_SSLV3_ALERT_BAD_CERTIFICATE,
		bssl.SSL_R_SSLV3_ALERT_UNSUPPORTED_CERTIFICATE,
		bssl.SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED,
		bssl.SSL_R_SSLV3_ALERT_CERTIFICATE_EXPIRED,
		bssl.SSL_R_SSLV3_ALERT_CERTIFICATE_UNKNOWN,
		bssl.SSL_R_TLSV1_ALERT_ACCESS_DENIED,
		bssl.SSL_R_TLSV1_ALERT_CERTIFICATE_REQUIRED,
		bssl.SSL_R_TLSV1_ALERT_UNKNOWN_CA:
		return base.ERR_BAD_SSL_CLIENT_AUTH_CERT
	case bssl.SSL_R_SSLV3_ALERT_DECOMPRESSION_FAILURE:
		return base.ERR_SSL_DECOMPRESSION_FAILURE_ALERT
	case bssl.SSL_R_SSLV3_ALERT_BAD_RECORD_MAC:
		return base.ERR_SSL_BAD_RECORD_MAC_ALERT
	case bssl.SSL_R_TLSV1_ALERT_DECRYPT_ERROR:
		return base.ERR_SSL_DECRYPT_ERROR_ALERT
	case bssl.SSL_R_TLSV1_ALERT_UNRECOGNIZED_NAME:
		return base.ERR_SSL_UNRECOGNIZED_NAME_ALERT
	case bssl.SSL_R_SERVER_CERT_CHANGED:
		return base.ERR_SSL_SERVER_CERT_CHANGED
	case bssl.SSL_R_WRONG_VERSION_ON_EARLY_DATA:
		return base.ERR_WRONG_VERSION_ON_EARLY_DATA
	case bssl.SSL_R_TLS13_DOWNGRADE:
		return base.ERR_TLS13_DOWNGRADE_DETECTED
	case bssl.SSL_R_ECH_REJECTED:
		return base.ERR_ECH_NOT_NEGOTIATED
	case bssl.SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE:
		// The handshake adds the ClientHello diagnostic after the alert.
		if errors.Is(err, bssl.SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO) {
			return base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH
		}
		return base.ERR_SSL_PROTOCOL_ERROR
	case bssl.SSL_R_KEY_USAGE_BIT_INCORRECT:
		return base.ERR_SSL_KEY_USAGE_INCOMPATIBLE
	default:
		return base.ERR_SSL_PROTOCOL_ERROR
	}
}

// The second result is the SSL reason in OpenSSLErrorInfo, or zero if the
// error is a retry, a net error, or a host transport failure.
func mapOpenSSLErrorWithDetails(err error) (base.NetError, bssl.Reason) {
	switch {
	case err == nil:
		return base.OK, 0
	case err == bssl.ErrWantRead || err == bssl.ErrWantWrite:
		return base.ERR_IO_PENDING, 0
	case errors.Is(err, context.Canceled), errors.Is(err, net.ErrClosed):
		return base.ERR_ABORTED, 0
	case errors.Is(err, bssl.ErrEarlyDataRejected):
		return base.ERR_EARLY_DATA_REJECTED, 0
	}

	// Only walk the error chain after dispatching SSL_get_error results.
	var code base.NetError
	var alert *bssl.AlertError
	var reason bssl.Reason
	switch {
	case errors.As(err, &code):
		// Includes the net error saved by the certificate verifier.
		return code, 0
	case errors.As(err, &alert):
		if errors.Is(err, context.DeadlineExceeded) {
			return base.ERR_TIMED_OUT, 0
		}
		// Sending an alert does not add a peer alert to the error queue.
		if alert.Remote {
			reason = bssl.SSL_AD_REASON_OFFSET + bssl.Reason(alert.Alert)
		} else {
			errors.As(alert.Err, &reason)
		}
	case !errors.As(err, &reason):
		return base.MapSystemError(err), 0
	}
	return mapOpenSSLErrorSSL(reason, err), reason
}

func getNetSSLVersion(ssl *bssl.Conn) Version {
	switch ssl.Version() {
	case bssl.TLS10:
		return ConnectionVersionTLS1
	case bssl.TLS11:
		return ConnectionVersionTLS11
	case bssl.TLS12:
		return ConnectionVersionTLS12
	case bssl.TLS13:
		return ConnectionVersionTLS13
	default:
		panic("GetNetSSLVersion: unknown TLS version")
	}
}
