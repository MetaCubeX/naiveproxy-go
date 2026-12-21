// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of include/openssl/{ssl,ssl3,tls1}.h and ssl/internal.h in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"errors"
	"fmt"
)

type clientHelloType uint8

const (
	clientHelloUnencrypted clientHelloType = iota
	clientHelloInner
	clientHelloOuter
)

const (
	echClientOuter           = 0
	echClientInner           = 1
	echConfirmationSignalLen = 8
)

type echStatus uint8

const (
	echNone echStatus = iota
	echAccepted
	echRejected
)

const (
	TLS10 uint16 = 0x0301
	TLS11 uint16 = 0x0302
	TLS12 uint16 = 0x0303
	TLS13 uint16 = 0x0304

	maxSessionIDLength = 32
	recordHeaderLength = 5
	maxPlainLength     = 16384
	maxEncryptedLength = maxPlainLength + 256 + 64
	MaxCertList        = 100 * 1024

	recordChangeCipherSpec byte = 20
	recordAlert            byte = 21
	recordHandshake        byte = 22
	recordApplicationData  byte = 23
	alertWarning           byte = 1
	alertFatal             byte = 2

	mtHelloRequest          byte = 0
	mtClientHello           byte = 1
	mtServerHello           byte = 2
	mtNewSessionTicket      byte = 4
	mtEndOfEarlyData        byte = 5
	mtEncryptedExtensions   byte = 8
	mtCertificate           byte = 11
	mtServerKeyExchange     byte = 12
	mtCertificateRequest    byte = 13
	mtServerHelloDone       byte = 14
	mtCertificateVerify     byte = 15
	mtClientKeyExchange     byte = 16
	mtFinished              byte = 20
	mtCertificateStatus     byte = 22
	mtKeyUpdate             byte = 24
	mtCompressedCertificate byte = 25
	mtMessageHash           byte = 254

	extServerName                    uint16 = 0
	extStatusRequest                 uint16 = 5
	extSupportedGroups               uint16 = 10
	extECPointFormats                uint16 = 11
	extSignatureAlgorithms           uint16 = 13
	extSRTP                          uint16 = 14
	extALPN                          uint16 = 16
	extSCT                           uint16 = 18
	extClientCertType                uint16 = 19
	extServerCertType                uint16 = 20
	extPadding                       uint16 = 21
	extExtendedMasterSecret          uint16 = 23
	extCertCompression               uint16 = 27
	extDelegatedCredential           uint16 = 34
	extSessionTicket                 uint16 = 35
	extPreSharedKey                  uint16 = 41
	extEarlyData                     uint16 = 42
	extSupportedVersions             uint16 = 43
	extCookie                        uint16 = 44
	extPSKKeyExchangeModes           uint16 = 45
	extCertificateAuthorities        uint16 = 47
	extKeyShare                      uint16 = 51
	extQUICTransportParameters       uint16 = 57
	extTLSFlags                      uint16 = 62
	extServerPadding                 uint16 = 4832
	extNextProtoNeg                  uint16 = 13172
	extALPSOld                       uint16 = 17513
	extALPS                          uint16 = 17613
	extChannelID                     uint16 = 30032
	extPAKE                          uint16 = 0x8a3b
	extTrustAnchors                  uint16 = 0xca34
	extECH                           uint16 = 0xfe0d
	extECHOuterExtensions            uint16 = 0xfd00
	extRenegotiate                   uint16 = 0xff01
	extQUICTransportParametersLegacy uint16 = 0xffa5

	CertCompressionBrotli uint16 = 2
)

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

// AlertError records a terminating alert and the underlying diagnostic.
type AlertError struct {
	Alert  uint8
	Remote bool
	Err    error
}

func (a *AlertError) Error() string {
	if a.Remote {
		return fmt.Sprintf("TLS: remote alert %d", a.Alert)
	}
	return fmt.Sprintf("TLS: %v (alert %d)", a.Err, a.Alert)
}

func (a *AlertError) Unwrap() error { return a.Err }

// Reason is an SSL_R code from BoringSSL's error queue. Some local errors
// (including TLS 1.2 key-usage failures) do not emit a wire alert.
type Reason int

func fail(alert byte, reason error) error  { return &AlertError{Alert: alert, Err: reason} }
func internalError(reason string) error    { return fail(SSL_AD_INTERNAL_ERROR, errors.New(reason)) }
func decodeError(reason string) error      { return fail(SSL_AD_DECODE_ERROR, errors.New(reason)) }
func illegalParameter(reason string) error { return fail(SSL_AD_ILLEGAL_PARAMETER, errors.New(reason)) }
