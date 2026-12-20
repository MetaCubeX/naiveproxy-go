// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright 2005 Nokia. All rights reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of ssl/ssl_stat.cc in NaiveProxy v154.0.8037.49-5.

package ssl

// AlertDescStringLong returns BoringSSL's description of a TLS alert.
func AlertDescStringLong(value uint8) string {
	switch value {
	case SSL_AD_CLOSE_NOTIFY:
		return "close notify"
	case SSL_AD_UNEXPECTED_MESSAGE:
		return "unexpected_message"
	case SSL_AD_BAD_RECORD_MAC:
		return "bad record mac"
	case SSL_AD_DECOMPRESSION_FAILURE:
		return "decompression failure"
	case SSL_AD_HANDSHAKE_FAILURE:
		return "handshake failure"
	case SSL_AD_NO_CERTIFICATE:
		return "no certificate"
	case SSL_AD_BAD_CERTIFICATE:
		return "bad certificate"
	case SSL_AD_UNSUPPORTED_CERTIFICATE:
		return "unsupported certificate"
	case SSL_AD_CERTIFICATE_REVOKED:
		return "certificate revoked"
	case SSL_AD_CERTIFICATE_EXPIRED:
		return "certificate expired"
	case SSL_AD_CERTIFICATE_UNKNOWN:
		return "certificate unknown"
	case SSL_AD_ILLEGAL_PARAMETER:
		return "illegal parameter"
	case SSL_AD_DECRYPTION_FAILED:
		return "decryption failed"
	case SSL_AD_RECORD_OVERFLOW:
		return "record overflow"
	case SSL_AD_UNKNOWN_CA:
		return "unknown CA"
	case SSL_AD_ACCESS_DENIED:
		return "access denied"
	case SSL_AD_DECODE_ERROR:
		return "decode error"
	case SSL_AD_DECRYPT_ERROR:
		return "decrypt error"
	case SSL_AD_EXPORT_RESTRICTION:
		return "export restriction"
	case SSL_AD_PROTOCOL_VERSION:
		return "protocol version"
	case SSL_AD_INSUFFICIENT_SECURITY:
		return "insufficient security"
	case SSL_AD_INTERNAL_ERROR:
		return "internal error"
	case SSL_AD_INAPPROPRIATE_FALLBACK:
		return "inappropriate fallback"
	case SSL_AD_USER_CANCELLED:
		return "user canceled"
	case SSL_AD_NO_RENEGOTIATION:
		return "no renegotiation"
	case SSL_AD_MISSING_EXTENSION:
		return "missing extension"
	case SSL_AD_UNSUPPORTED_EXTENSION:
		return "unsupported extension"
	case SSL_AD_CERTIFICATE_UNOBTAINABLE:
		return "certificate unobtainable"
	case SSL_AD_UNRECOGNIZED_NAME:
		return "unrecognized name"
	case SSL_AD_BAD_CERTIFICATE_STATUS_RESPONSE:
		return "bad certificate status response"
	case SSL_AD_BAD_CERTIFICATE_HASH_VALUE:
		return "bad certificate hash value"
	case SSL_AD_UNKNOWN_PSK_IDENTITY:
		return "unknown PSK identity"
	case SSL_AD_CERTIFICATE_REQUIRED:
		return "certificate required"
	case SSL_AD_NO_APPLICATION_PROTOCOL:
		return "no application protocol"
	case SSL_AD_ECH_REQUIRED:
		return "ECH required"
	default:
		return "unknown"
	}
}
