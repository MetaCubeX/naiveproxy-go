// Copyright The BoringSSL Authors
// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Copyright 2005 Nokia. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/internal.h in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"context"
	"io"
	"time"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/hpke"
)

// Cipher is the read-only SSL_CIPHER shared by a session and its QUIC callbacks.
type Cipher struct {
	name, standardName string
	protocolID         uint16
	algorithmMKey      keyExchange
	algorithmAuth      authType
	algorithmEnc       cipherType
	algorithmMAC       cipherMAC
	algorithmPRF       handshakeMAC
}

type keyExchange uint32
type authType uint32
type cipherType uint32
type cipherMAC uint32
type handshakeMAC uint32

const (
	kRSA keyExchange = 1 << iota
	kECDHE
	kPSK
	kGeneric
)

const (
	aRSASign authType = 1 << iota
	aRSADecrypt
	aECDSA
	aPSK
	aGeneric
	aCert = aRSASign | aRSADecrypt | aECDSA
)

const (
	tripleDES cipherType = 1 << iota
	aes128CBC
	aes256CBC
	aes128GCM
	aes256GCM
	chacha20Poly1305
	aesAll = aes128CBC | aes256CBC | aes128GCM | aes256GCM
)

const (
	macSHA1 cipherMAC = 1 << iota
	macSHA256
	macAEAD
)

const (
	prfDefault handshakeMAC = 1 << iota
	prfSHA256
	prfSHA384
)

type cipherPreferenceList struct {
	ciphers      []*Cipher
	inGroupFlags []bool
}

// publicKey, publicName and cipherSuites point into raw.
type echConfig struct {
	raw                                 []byte
	publicKey, publicName, cipherSuites []byte
	kemID                               uint16
	maximumNameLength, configID         uint8
}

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

type hsWait uint8

// ssl_hs_wait_t keeps the values of the omitted server, handoff, private-key
// and pending-ticket states reserved.
const (
	hsError                hsWait = 0
	hsOK                   hsWait = 1
	hsReadServerHello      hsWait = 2
	hsReadMessage          hsWait = 3
	hsFlush                hsWait = 4
	hsX509Lookup           hsWait = 8
	hsEarlyReturn          hsWait = 12
	hsEarlyDataRejected    hsWait = 13
	hsReadChangeCipherSpec hsWait = 15
	hsCertificateVerify    hsWait = 16
)

const (
	greaseCipher = iota
	greaseGroup
	greaseExtension1
	greaseExtension2
	greaseVersion
	greaseTicketExtension
	greaseECHConfigID
	greaseSignatureAlgorithm
)

type handshake struct {
	ssl                    *Conn
	config                 *Config
	wait                   hsWait
	state                  clientState
	tls13State             client13State
	minVersion, maxVersion uint16

	secret, earlyTrafficSecret                   []byte
	clientHandshakeSecret, serverHandshakeSecret []byte
	clientTrafficSecret0, serverTrafficSecret0   []byte
	extensionsSent, innerExtensionsSent          uint32
	earlyDataWritten                             uint32
	handshakeErr                                 error
	keyShares                                    []keyShare
	preSharedKeys                                []*Session
	transcript                                   transcript
	innerTranscript                              transcript
	innerClientRandom                            [ssl3RandomSize]byte
	cookie, echClientOuter, echRetryConfigs      []byte
	keyShareBytes                                []byte
	peerSigAlgs                                  []uint16
	peerKey                                      []byte
	extensionPermutation                         []uint8
	echHPKECtx                                   *hpke.Context
	caNames                                      [][]byte
	peerAvailableTrustAnchors                    []byte
	certificateTypes                             []byte
	peerPubKey                                   *evp.PKey
	newSession, earlySession                     *Session
	selectedECHConfig                            *echConfig
	newCipher                                    *Cipher
	keyBlock                                     []byte

	echAuthenticatedReject                          bool
	handshakeFinalized                              bool
	certRequest, certificateStatusExpected          bool
	inFalseStart, inEarlyData                       bool
	earlyDataOffered, canEarlyWrite, isEarlyVersion bool
	ticketExpected, extendedMasterSecret            bool
	peerMatchedTrustAnchor                          bool
	clientVersion                                   uint16
	sessionID                                       []byte
	greaseSeed                                      [greaseSignatureAlgorithm + 1]byte

	ctx context.Context
}

type sslExtension struct {
	typ     uint16
	allowed bool
	present bool
	data    bs.CBS
	offset  int // Start of data relative to the extension block.
}

func newSSLExtension(typ uint16, allowed bool) sslExtension {
	return sslExtension{typ: typ, allowed: allowed}
}

const flagResumptionAcrossNames = 1 << 8

type CertCompression struct {
	Decompress func(uncompressedLen int, in []byte) ([]byte, bool)
	ID         uint16
}

// ssl_shutdown_t from ssl/internal.h.
type shutdownState uint8

const (
	shutdownNone shutdownState = iota
	shutdownCloseNotify
	shutdownError
)

type echStatus uint8

const (
	echNone echStatus = iota
	echAccepted
	echRejected
)

type ssl3State struct {
	readSequence, writeSequence                         uint64
	serverRandom, clientRandom                          [ssl3RandomSize]byte
	readBuffer, writeBuffer                             sslBuffer
	pendingAppData                                      []byte
	unreportedBytesWritten                              int
	pendingWrite                                        []byte
	pendingWriteType                                    byte
	readShutdown, writeShutdown                         shutdownState
	readError                                           error
	quicReadLevel, quicWriteLevel                       EncryptionLevel
	version                                             uint16
	emptyRecordCount, warningAlertCount, keyUpdateCount uint8
	echStatus                                           echStatus
	hasMessage                                          bool
	initialHandshakeComplete                            bool
	sessionReused                                       bool
	sendConnectionBinding                               bool
	keyUpdatePending                                    bool
	earlyDataAccepted                                   bool
	alertDispatch                                       bool
	renegotiatePending                                  bool
	usedHelloRetryRequest                               bool
	serverSentRequestedPadding                          bool

	hsBuf, pendingHSData, pendingFlight                   []byte
	pendingFlightOffset                                   uint32
	earlyDataReason                                       earlyDataReason
	aeadReadCtx, aeadWriteCtx                             aeadContext
	hs                                                    *handshake
	writeTrafficSecret, readTrafficSecret, exporterSecret []byte
	previousClientFinished, previousServerFinished        []byte
	sendAlertBytes                                        [2]byte
	establishedSession                                    *Session
	alpnSelected                                          string
	peerQUICTransportParams                               []byte
}

type alpsConfig struct {
	protocol string
	settings []byte
}

// Config is the SSL_CONFIG owned by a single SSL. It may be released as soon
// as the handshake and any possibility of renegotiation have ended.
type Config struct {
	MaxVersion, MinVersion                   uint16
	cipherList, tls13CipherList              cipherPreferenceList
	CustomVerifyCallback                     func(context.Context, *Conn, *byte) error
	RequestedTrustAnchors                    []byte
	Groups, KeyShares                        []uint16
	alpnClientProtoList                      []byte
	alpsConfigs                              []alpsConfig
	quicTransportParams                      []byte
	VerifySigAlgs                            []uint16
	clientECHConfigList                      []byte
	serverPaddingRequest                     *uint16
	EnableECHGrease, RejectUnusableECHConfig bool
	EnableSCT, EnableOCSP                    bool
	shedHandshakeConfig                      bool
	quicUseLegacyCodepoint                   bool
	PermuteExtensions, UseNewALPSCodepoint   bool

	CertCallback  func(*Conn) error
	NoAESHardware bool
}

type sessionType uint8

const (
	sessionNotResumable sessionType = iota
	sessionID
	sessionTicket
	sessionPSK
)

type sessionDupFlags uint8

const (
	sessionDupAuthOnly    sessionDupFlags = 0
	sessionIncludeTicket  sessionDupFlags = 1
	sessionIncludeNonAuth sessionDupFlags = 2
	sessionDupAll                         = sessionIncludeTicket | sessionIncludeNonAuth
)

// Context holds SSL_CTX defaults. Finish configuring it before publishing it
// to connections. SSL_new copies selected Config defaults. The compression
// registry, cache policy and clock remain shared. SSL_get_ciphers uses the
// context's TLS 1.2 list until a connection installs its own.
type Context struct {
	Config
	quicMethod                           QUICMethod
	SessionTimeout, sessionPSKDHETimeout uint32
	NewSessionCallback                   func(*Conn, *Session)
	options, mode                        uint32
	ReverifyOnResume                     bool
	CertCompression                      []CertCompression
	Now                                  func() time.Time
	GreaseEnabled, GreaseSigAlgs         bool
	EnableEarlyData                      bool
}

// Conn is the client SSLImpl with its SSL3_STATE. Only the owning network
// sequence enters an SSL. TCP uses a non-blocking BIO and QUIC supplies
// CRYPTO data and receives callbacks on the same object.
type Conn struct {
	config        *Config
	transport     io.ReadWriter
	handshakeFunc func(*handshake) (hsWait, error)
	ssl3State
	session         *Session
	ctx             *Context
	exData          any
	options, mode   uint32
	hostname        string
	quicMethod      QUICMethod
	renegotiateMode RenegotiateMode
	EnableEarlyData bool

	// Host lifetime is independent of a TLS alert shutting down writes.
	closed bool
}

// Verification results in ssl_session_st come from include/openssl/x509.h.
type x509VerifyResult int

const (
	x509VOK                         x509VerifyResult = 0
	x509VErrApplicationVerification x509VerifyResult = 50
	x509VErrInvalidCall             x509VerifyResult = 65
)

// Session is an immutable client cache entry after publication to NewSessionCallback.
// The cache never receives an unauthenticated or partially built session.
type Session struct {
	sslVersion, groupID, peerSignatureAlgorithm            uint16
	secret, sessionID                                      []byte
	certs                                                  [][]byte
	verifyResult                                           x509VerifyResult
	timeout, authTimeout                                   uint32
	time                                                   uint64
	cipher                                                 *Cipher
	ticket, signedCertTimestampList, ocspResponse          []byte
	originalHandshakeHash                                  []byte
	ticketLifetimeHint, ticketAgeAdd, ticketMaxEarlyData   uint32
	earlyALPN                                              string
	localApplicationSettings, peerApplicationSettings      []byte
	extendedMasterSecret, notResumable, ticketAgeAddValid  bool
	isQUIC, hasApplicationSettings, isResumableAcrossNames bool
}
