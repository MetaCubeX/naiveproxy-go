// Copyright The BoringSSL Authors
// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Copyright 2005 Nokia. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of include/openssl/ssl.h in NaiveProxy v154.0.8037.49-5.

// Package ssl implements the BoringSSL client handshake and TLS record layer.
package ssl

// SSL_get_error results which suspend the client handshake or record I/O.
type sslError int

const (
	ErrWantRead              sslError = 2
	ErrWantWrite             sslError = 3
	ErrWantX509Lookup        sslError = 4
	ErrEarlyDataRejected     sslError = 15
	ErrWantCertificateVerify sslError = 16
	ErrWantRenegotiate       sslError = 19
)

const (
	ssl3Version uint16 = 0x0300
	TLS10       uint16 = 0x0301
	TLS11       uint16 = 0x0302
	TLS12       uint16 = 0x0303
	TLS13       uint16 = 0x0304
)

const (
	SSL_OP_LEGACY_SERVER_CONNECT uint32 = 0x00000004
	SSL_OP_NO_TICKET             uint32 = 0x00004000
	SSL_OP_ALL                          = SSL_OP_LEGACY_SERVER_CONNECT
	SSL_OP_NO_TLSv1_2            uint32 = 0x08000000
	SSL_OP_NO_TLSv1_3            uint32 = 0x20000000
)

const (
	SSL_MODE_ENABLE_PARTIAL_WRITE       uint32 = 0x00000001
	SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER uint32 = 0x00000002
	SSL_MODE_NO_AUTO_CHAIN              uint32 = 0x00000008
	SSL_MODE_ENABLE_FALSE_START         uint32 = 0x00000080
	SSL_MODE_CBC_RECORD_SPLITTING       uint32 = 0x00000100
)

const (
	SignRSAPKCS1SHA1     uint16 = 0x0201
	SignRSAPKCS1SHA256   uint16 = 0x0401
	SignRSAPKCS1SHA384   uint16 = 0x0501
	SignRSAPKCS1SHA512   uint16 = 0x0601
	SignECDSAP256SHA256  uint16 = 0x0403
	SignECDSAP384SHA384  uint16 = 0x0503
	SignECDSAP521SHA512  uint16 = 0x0603
	SignRSAPSSRSAESHA256 uint16 = 0x0804
	SignRSAPSSRSAESHA384 uint16 = 0x0805
	SignRSAPSSRSAESHA512 uint16 = 0x0806
	SignMLDSA44          uint16 = 0x0904
	SignMLDSA65          uint16 = 0x0905
	SignMLDSA87          uint16 = 0x0906
	signRSAPKCS1MD5SHA1  uint16 = 0xff01
)

// Cipher suite protocol IDs.
const (
	SSL_CIPHER_AES_128_GCM_SHA256                        = 0x1301
	SSL_CIPHER_AES_256_GCM_SHA384                        = 0x1302
	SSL_CIPHER_CHACHA20_POLY1305_SHA256                  = 0x1303
	SSL_CIPHER_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256       = 0xc02b
	SSL_CIPHER_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384       = 0xc02c
	SSL_CIPHER_ECDHE_RSA_WITH_AES_128_GCM_SHA256         = 0xc02f
	SSL_CIPHER_ECDHE_RSA_WITH_AES_256_GCM_SHA384         = 0xc030
	SSL_CIPHER_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256   = 0xcca8
	SSL_CIPHER_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = 0xcca9
	SSL_CIPHER_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256   = 0xccac
	SSL_CIPHER_ECDHE_ECDSA_WITH_AES_128_CBC_SHA          = 0xc009
	SSL_CIPHER_ECDHE_ECDSA_WITH_AES_256_CBC_SHA          = 0xc00a
	SSL_CIPHER_ECDHE_RSA_WITH_AES_128_CBC_SHA            = 0xc013
	SSL_CIPHER_ECDHE_RSA_WITH_AES_256_CBC_SHA            = 0xc014
	SSL_CIPHER_ECDHE_PSK_WITH_AES_128_CBC_SHA            = 0xc035
	SSL_CIPHER_ECDHE_PSK_WITH_AES_256_CBC_SHA            = 0xc036
	SSL_CIPHER_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256       = 0xc023
	SSL_CIPHER_ECDHE_RSA_WITH_AES_128_CBC_SHA256         = 0xc027
	SSL_CIPHER_RSA_WITH_AES_128_GCM_SHA256               = 0x009c
	SSL_CIPHER_RSA_WITH_AES_256_GCM_SHA384               = 0x009d
	SSL_CIPHER_RSA_WITH_AES_128_CBC_SHA                  = 0x002f
	SSL_CIPHER_RSA_WITH_AES_256_CBC_SHA                  = 0x0035
	SSL_CIPHER_PSK_WITH_AES_128_CBC_SHA                  = 0x008c
	SSL_CIPHER_PSK_WITH_AES_256_CBC_SHA                  = 0x008d
	SSL_CIPHER_RSA_WITH_3DES_EDE_CBC_SHA                 = 0x000a
)

const maxSessionIDLength = 32

const maxMasterKeyLength = 48

const (
	defaultSessionTimeout       = 2 * 60 * 60
	defaultSessionPSKDHETimeout = 2 * 24 * 60 * 60
	defaultSessionAuthTimeout   = 7 * 24 * 60 * 60
)

const (
	GroupP256           uint16 = 23
	GroupP384           uint16 = 24
	GroupP521           uint16 = 25
	GroupX25519         uint16 = 29
	GroupX25519MLKEM768 uint16 = 0x11ec
	// Recognized by the group filter, not offered by this client.
	groupMLKEM1024 uint16 = 0x0202
)

type EncryptionLevel uint8

const (
	EncryptionInitial EncryptionLevel = iota
	EncryptionEarlyData
	EncryptionHandshake
	EncryptionApplication
)

// QUICMethod is the SSL_QUIC_METHOD table. A context can share it across
// connections. Each call identifies its SSL and lends its buffers only for
// the duration of the callback. False reports failure to the record layer.
type QUICMethod interface {
	SetReadSecret(conn *Conn, level EncryptionLevel, cipher *Cipher, secret []byte) bool
	SetWriteSecret(conn *Conn, level EncryptionLevel, cipher *Cipher, secret []byte) bool
	AddHandshakeData(conn *Conn, level EncryptionLevel, data []byte) bool
	FlushFlight(conn *Conn) bool
	SendAlert(conn *Conn, level EncryptionLevel, alert uint8) bool
}

type earlyDataReason uint8

const (
	earlyDataUnknown               earlyDataReason = 0
	earlyDataDisabled              earlyDataReason = 1
	earlyDataAccepted              earlyDataReason = 2
	earlyDataProtocolVersion       earlyDataReason = 3
	earlyDataPeerDeclined          earlyDataReason = 4
	earlyDataNoSessionOffered      earlyDataReason = 5
	earlyDataSessionNotResumed     earlyDataReason = 6
	earlyDataUnsupportedForSession earlyDataReason = 7
	earlyDataHelloRetryRequest     earlyDataReason = 8
	earlyDataALPNMismatch          earlyDataReason = 9
	earlyDataALPSMismatch          earlyDataReason = 14
)

// RenegotiateMode keeps the two ssl_renegotiate_mode_t values used by the
// proxy. Explicit mode retains the TLS 1.2 config until ALPN is known.
type RenegotiateMode uint8

const (
	RenegotiateNever    RenegotiateMode = 0
	RenegotiateExplicit RenegotiateMode = 4
)

const MaxCertList = 1024 * 100
