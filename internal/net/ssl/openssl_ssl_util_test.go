package ssl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"syscall"
	"testing"

	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

func TestMapLastOpenSSLError(t *testing.T) {
	check := func(err error, want base.NetError) {
		t.Helper()
		if got := mapLastOpenSSLError(err); got != want {
			t.Errorf("mapLastOpenSSLError(%v) = %v, want %v", err, got, want)
		}
		mapped := mapPayloadError(err)
		var reason bssl.Reason
		if _, ok := err.(*bssl.AlertError); ok || errors.As(err, &reason) {
			if !errors.Is(mapped, want) || !errors.Is(mapped, err) {
				t.Errorf("mapPayloadError(%v) = %v, want cause and %v", err, mapped, want)
			}
		} else if err == bssl.ErrWantRead || err == bssl.ErrWantWrite {
			if mapped != base.ERR_IO_PENDING {
				t.Errorf("mapPayloadError(%v) = %v, want ERR_IO_PENDING", err, mapped)
			}
		} else if mapped != err {
			t.Errorf("mapPayloadError changed host error %v", err)
		}
	}
	check(nil, base.OK)
	check(bssl.ErrWantRead, base.ERR_IO_PENDING)
	check(bssl.ErrWantWrite, base.ERR_IO_PENDING)
	check(bssl.ErrEarlyDataRejected, base.ERR_EARLY_DATA_REJECTED)
	check(fmt.Errorf("handshake: %w", bssl.ErrEarlyDataRejected), base.ERR_EARLY_DATA_REJECTED)
	check(context.Canceled, base.ERR_ABORTED)
	check(net.ErrClosed, base.ERR_ABORTED)
	check(context.DeadlineExceeded, base.ERR_TIMED_OUT)
	check(ErrClientAuthCertNeeded, base.ERR_SSL_CLIENT_AUTH_CERT_NEEDED)
	check(bssl.SSL_R_KEY_USAGE_BIT_INCORRECT, base.ERR_SSL_KEY_USAGE_INCOMPATIBLE)
	check(fmt.Errorf("wrapped: %w", bssl.SSL_R_KEY_USAGE_BIT_INCORRECT), base.ERR_SSL_KEY_USAGE_INCOMPATIBLE)
	check(bssl.SSL_R_CANNOT_PARSE_LEAF_CERT, base.ERR_SSL_PROTOCOL_ERROR)
	check(bssl.SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO, base.ERR_SSL_PROTOCOL_ERROR)
	check(errors.New("host error"), base.ERR_FAILED)
	check(io.EOF, base.ERR_CONNECTION_CLOSED)
	check(io.ErrUnexpectedEOF, base.ERR_CONNECTION_CLOSED)
	check(io.ErrClosedPipe, base.ERR_CONNECTION_RESET)
	for _, errno := range []syscall.Errno{syscall.ECONNRESET, syscall.ENETRESET, syscall.EPIPE} {
		check(&net.OpError{Op: "read", Net: "tcp", Err: errno}, base.ERR_CONNECTION_RESET)
	}
	if runtime.GOOS == "windows" {
		for _, errno := range []syscall.Errno{10054, 10052, 109} {
			check(&net.OpError{Op: "read", Net: "tcp", Err: errno}, base.ERR_CONNECTION_RESET)
		}
		for _, errno := range []syscall.Errno{996, 10101} {
			check(&net.OpError{Op: "read", Net: "tcp", Err: errno}, base.ERR_CONNECTION_CLOSED)
		}
	} else {
		check(syscall.Errno(10054), base.ERR_FAILED)
	}
	for _, tc := range []struct {
		alert byte
		cause error
		want  base.NetError
	}{
		{46, base.ERR_CERT_DATE_INVALID, base.ERR_CERT_DATE_INVALID},
		{46, base.ERR_SSL_SERVER_CERT_BAD_FORMAT, base.ERR_SSL_SERVER_CERT_BAD_FORMAT},
		{46, context.DeadlineExceeded, base.ERR_TIMED_OUT},
		{46, context.Canceled, base.ERR_ABORTED},
		{47, bssl.SSL_R_KEY_USAGE_BIT_INCORRECT, base.ERR_SSL_KEY_USAGE_INCOMPATIBLE},
		{47, bssl.SSL_R_CANNOT_PARSE_LEAF_CERT, base.ERR_SSL_PROTOCOL_ERROR},
		{47, bssl.SSL_R_TLS13_DOWNGRADE, base.ERR_TLS13_DOWNGRADE_DETECTED},
		{47, bssl.SSL_R_SERVER_CERT_CHANGED, base.ERR_SSL_SERVER_CERT_CHANGED},
		{70, bssl.SSL_R_WRONG_VERSION_ON_EARLY_DATA, base.ERR_WRONG_VERSION_ON_EARLY_DATA},
		{70, bssl.SSL_R_UNSUPPORTED_PROTOCOL, base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH},
		{70, errors.New("wrong SSL version"), base.ERR_SSL_PROTOCOL_ERROR},
		{20, errors.New("bad record MAC"), base.ERR_SSL_PROTOCOL_ERROR},
		{51, errors.New("bad signature"), base.ERR_SSL_PROTOCOL_ERROR},
	} {
		check(&bssl.AlertError{Alert: tc.alert, Err: fmt.Errorf("wrapped: %w", tc.cause)}, tc.want)
	}
	// handshake_failure changes meaning depending on when it was received.
	check(errors.Join(bssl.SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE, bssl.SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO), base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH)
	check(&bssl.AlertError{Alert: 40, Remote: true, Err: bssl.SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO}, base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH)
	check(&bssl.AlertError{Alert: 40, Err: bssl.SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO}, base.ERR_SSL_PROTOCOL_ERROR)
	check(&bssl.AlertError{Alert: 47, Remote: true, Err: bssl.SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO}, base.ERR_SSL_PROTOCOL_ERROR)
	for _, tc := range []struct {
		alerts []byte
		want   base.NetError
	}{
		{[]byte{70, 71}, base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH},
		{[]byte{42, 43, 44, 45, 46, 48, 116}, base.ERR_BAD_SSL_CLIENT_AUTH_CERT},
		{[]byte{30}, base.ERR_SSL_DECOMPRESSION_FAILURE_ALERT},
		{[]byte{20}, base.ERR_SSL_BAD_RECORD_MAC_ALERT},
		{[]byte{51}, base.ERR_SSL_DECRYPT_ERROR_ALERT},
		{[]byte{112}, base.ERR_SSL_UNRECOGNIZED_NAME_ALERT},
		{[]byte{10, 40, 47, 49, 50, 80, 120}, base.ERR_SSL_PROTOCOL_ERROR},
	} {
		for _, alert := range tc.alerts {
			check(&bssl.AlertError{Alert: alert, Remote: true}, tc.want)
			check(bssl.SSL_AD_REASON_OFFSET+bssl.Reason(alert), tc.want)
		}
	}
}

func TestOpenSSLErrorQueueOrder(t *testing.T) {
	handshakeFailure := bssl.SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE
	onClientHello := bssl.SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO
	for _, tc := range []struct {
		err    error
		want   base.NetError
		reason bssl.Reason
	}{
		{fmt.Errorf("read: %w", bssl.ErrWantRead), base.ERR_IO_PENDING, 0},
		{fmt.Errorf("write: %w", bssl.ErrWantWrite), base.ERR_IO_PENDING, 0},
		{errors.Join(base.ERR_CERT_INVALID, bssl.ErrEarlyDataRejected), base.ERR_CERT_INVALID, 0},
		{errors.Join(bssl.SSL_R_UNSUPPORTED_PROTOCOL, base.ERR_CERT_INVALID), base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH, bssl.SSL_R_UNSUPPORTED_PROTOCOL},
		{errors.Join(base.ERR_CERT_INVALID, bssl.SSL_R_UNSUPPORTED_PROTOCOL), base.ERR_CERT_INVALID, 0},
		{errors.Join(handshakeFailure, bssl.SSL_R_DECODE_ERROR, onClientHello), base.ERR_SSL_PROTOCOL_ERROR, handshakeFailure},
		{errors.Join(handshakeFailure, base.ERR_CERT_INVALID, onClientHello), base.ERR_SSL_PROTOCOL_ERROR, handshakeFailure},
		{errors.Join(handshakeFailure, onClientHello, base.ERR_CERT_INVALID), base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH, handshakeFailure},
		{&bssl.AlertError{Alert: 40, Remote: true, Err: errors.Join(handshakeFailure, onClientHello)}, base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH, handshakeFailure},
	} {
		got, reason := mapOpenSSLErrorWithDetails(tc.err)
		if got != tc.want || reason != tc.reason {
			t.Errorf("%v mapped to %v/%d, want %v/%d", tc.err, got, reason, tc.want, tc.reason)
		}
	}
}

func TestLocalSSLReasonMappings(t *testing.T) {
	for _, tc := range []struct {
		reason bssl.Reason
		want   base.NetError
	}{
		{bssl.SSL_R_NO_CIPHER_MATCH, base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH},
		{bssl.SSL_R_NO_SHARED_CIPHER, base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH},
		{bssl.SSL_R_READ_TIMEOUT_EXPIRED, base.ERR_TIMED_OUT},
		{bssl.SSL_R_UNKNOWN_CERTIFICATE_TYPE, base.ERR_NOT_IMPLEMENTED},
		{bssl.SSL_R_UNKNOWN_CIPHER_TYPE, base.ERR_NOT_IMPLEMENTED},
		{bssl.SSL_R_UNKNOWN_KEY_EXCHANGE_TYPE, base.ERR_NOT_IMPLEMENTED},
		{bssl.SSL_R_UNKNOWN_SSL_VERSION, base.ERR_NOT_IMPLEMENTED},
		{bssl.SSL_R_NO_COMMON_SIGNATURE_ALGORITHMS, base.ERR_SSL_CLIENT_AUTH_NO_COMMON_ALGORITHMS},
		{bssl.SSL_R_ECH_REJECTED, base.ERR_ECH_NOT_NEGOTIATED},
		{bssl.SSL_R_UNUSABLE_ECH_CONFIG_LIST, base.ERR_SSL_PROTOCOL_ERROR},
	} {
		for _, err := range []error{tc.reason, &bssl.AlertError{Alert: bssl.SSL_AD_HANDSHAKE_FAILURE, Err: tc.reason}} {
			if got := mapLastOpenSSLError(err); got != tc.want {
				t.Errorf("%v mapped to %v, want %v", err, got, tc.want)
			}
			if mapped := mapPayloadError(err); !errors.Is(mapped, tc.want) || !errors.Is(mapped, tc.reason) {
				t.Errorf("payload mapping lost code or cause for %v: %v", err, mapped)
			}
		}
	}
}

func TestNoCommonSignatureAlgorithmsMappedBySocket(t *testing.T) {
	err := bssl.SSL_R_NO_COMMON_SIGNATURE_ALGORITHMS
	if code, _ := mapOpenSSLErrorWithDetails(err); code != base.ERR_SSL_PROTOCOL_ERROR || mapLastOpenSSLError(err) != base.ERR_SSL_CLIENT_AUTH_NO_COMMON_ALGORITHMS {
		t.Fatal("local signing error should be refined at the socket layer")
	}
	remote := &bssl.AlertError{Alert: bssl.SSL_AD_HANDSHAKE_FAILURE, Remote: true, Err: err}
	if mapLastOpenSSLError(remote) != base.ERR_SSL_PROTOCOL_ERROR {
		t.Fatal("remote handshake failure must retain its own alert reason")
	}
}

func TestAccessDeniedMappedBySocket(t *testing.T) {
	err := &bssl.AlertError{Alert: bssl.SSL_AD_ACCESS_DENIED, Remote: true}
	if code, _ := mapOpenSSLErrorWithDetails(err); code != base.ERR_BAD_SSL_CLIENT_AUTH_CERT || mapLastOpenSSLError(err) != base.ERR_SSL_PROTOCOL_ERROR {
		t.Fatal("access_denied without CertificateRequest")
	}
}

func TestObsoleteSSLStatusForCipherSuite(t *testing.T) {
	for _, tc := range []struct {
		id   uint16
		want obsoleteSSLMask
	}{
		{0xdead, obsoleteSSLMaskKeyExchange | obsoleteSSLMaskCipher},
		{0x002f, obsoleteSSLMaskKeyExchange | obsoleteSSLMaskCipher},
		{0x009c, obsoleteSSLMaskKeyExchange},
		{0xc013, obsoleteSSLMaskCipher},
		{0xc02f, obsoleteSSLNone},
		{0x1303, obsoleteSSLNone},
	} {
		if got := obsoleteSSLStatusForCipherSuite(tc.id); got != tc.want {
			t.Fatalf("suite %04x: status %d want %d", tc.id, got, tc.want)
		}
	}
}
