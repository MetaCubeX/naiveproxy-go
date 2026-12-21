// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/internal.h and ssl/ssl_lib.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"context"
	"io"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/hpke"
)

const flagResumptionAcrossNames = 1 << 8

type CertCompression struct {
	Decompress func(uncompressedLen int, in []byte) ([]byte, bool)
	ID         uint16
}

type alpsConfig struct {
	protocol string
	settings []byte
}

// Config is the SSL_CONFIG owned by a single SSL. It may be released as soon
// as the handshake and any possibility of renegotiation have ended.
type Config struct {
	MaxVersion, MinVersion                 uint16
	cipherList, tls13CipherList            cipherPreferenceList
	CustomVerifyCallback                   func(context.Context, *Conn, *byte) error
	RequestedTrustAnchors                  []byte
	Groups, KeyShares                      []uint16
	alpnClientProtoList                    []byte
	alpsConfigs                            []alpsConfig
	quicTransportParams                    []byte
	clientECHConfigList                    []byte
	RejectUnusableECHConfig                bool
	VerifySigAlgs                          []uint16
	serverPaddingRequest                   *uint16
	EnableECHGrease, EnableSCT, EnableOCSP bool
	PermuteExtensions, UseNewALPSCodepoint bool
	shedHandshakeConfig                    bool
	CertCallback                           func(*Conn) error
	NoAESHardware                          bool
}

// Context holds SSL_CTX defaults. Finish configuring it before publishing it
// to connections. SSL_new copies selected Config defaults. The compression
// registry, cache policy and clock remain shared. SSL_get_ciphers uses the
// context's TLS 1.2 list until a connection installs its own.
type Context struct {
	Config
	quicMethod                           QUICMethod
	NewSessionCallback                   func(*Conn, *Session)
	CertCompression                      []CertCompression
	SessionTimeout, sessionPSKDHETimeout uint32
	Now                                  func() time.Time
	ReverifyOnResume                     bool
	GreaseEnabled, GreaseSigAlgs         bool
	options, mode                        uint32
	EnableEarlyData                      bool
}

// ssl_shutdown_t from ssl/internal.h.
type shutdownState uint8

const (
	shutdownNone shutdownState = iota
	shutdownCloseNotify
	shutdownError
)

type ssl3State struct {
	readSeq, writeSeq                                   uint64
	serverRandom, clientRandom                          [32]byte
	readBuffer, writeBuffer                             sslBuffer
	pendingAppData                                      []byte
	unreportedBytesWritten                              int
	pendingWrite                                        []byte
	pendingWriteType                                    byte
	readShutdown, writeShutdown                         shutdownState
	readErr                                             error
	readLevel, writeLevel                               EncryptionLevel
	version                                             uint16
	emptyRecordCount, warningAlertCount, keyUpdateCount uint8
	hasMessage                                          bool
	initialHandshakeComplete                            bool
	sessionReused                                       bool
	secureRenegotiation                                 bool
	keyUpdatePending                                    bool
	earlyDataAccepted                                   bool
	alertDispatch                                       bool
	renegotiatePending                                  bool
	usedHelloRetryRequest                               bool
	echStatus                                           echStatus
	serverSentRequestedPadding                          bool

	hsBuf, pendingHSData, pendingFlight            []byte
	pendingFlightOffset                            uint32
	earlyDataReason                                earlyDataReason
	readAEAD, writeAEAD                            aeadContext
	hs                                             *handshake
	writeSecret, readSecret, exporterSecret        []byte
	previousClientFinished, previousServerFinished []byte
	sendAlertBytes                                 [2]byte
	established                                    *Session
	alpn                                           string
	peerParams                                     []byte
}

// Conn is the client SSLImpl with its SSL3_STATE. Only the owning network
// sequence enters an SSL. TCP uses a non-blocking BIO and QUIC supplies
// CRYPTO data and receives callbacks on the same object.
type Conn struct {
	config    *Config
	transport io.ReadWriter
	ssl3State
	session         *Session
	ctx             *Context
	hostname        string
	options, mode   uint32
	EnableEarlyData bool
	exData          any
	quicMethod      QUICMethod
	handshakeFunc   func(*handshake) (hsWait, error)
	renegotiateMode RenegotiateMode

	// Host lifetime is independent of a TLS alert shutting down writes.
	quicStarted, quicClosed bool
	pendingWriteCopied      bool
	writeErr                error
}

func (c *Conn) isQUIC() bool { return c.quicMethod != nil }

func (c *Conn) InEarlyData() bool {
	if c.hs == nil {
		return false
	}
	return c.hs.inEarlyData
}

func (c *Conn) NegotiatedProtocol() string {
	if c.InEarlyData() {
		return c.hs.earlySession.earlyALPN
	}
	return c.alpn
}

func (c *Conn) HasApplicationSettings() bool {
	session := c.GetSession()
	return session != nil && session.hasApplicationSettings
}

func (c *Conn) PeerApplicationSettings() []byte {
	session := c.GetSession()
	if session == nil {
		return nil
	}
	return bytes.Clone(session.peerApplicationSettings)
}

func (c *Conn) DidResume() bool { return c.sessionReused || c.InEarlyData() }

func (c *Conn) GetCurrentCipher() *Cipher {
	session := c.GetSession()
	if session == nil {
		return nil
	}
	return session.cipher
}

func (c *Conn) HandshakeComplete() bool { return !c.InInit() }
func (c *Conn) EarlyDataAccepted() bool { return c.earlyDataAccepted }

type clientState uint8

const (
	stateStartConnect clientState = iota
	stateEnterEarlyData
	stateEarlyReverifyServerCertificate
	stateReadServerHello
	stateTLS13
	stateReadServerCertificate
	stateReadCertificateStatus
	stateVerifyServerCertificate
	stateReverifyServerCertificate
	stateReadServerKeyExchange
	stateReadCertificateRequest
	stateReadServerHelloDone
	stateSendClientCertificate
	stateSendClientKeyExchange
	stateSendClientCertificateVerify
	stateSendClientFinished
	stateFinishFlight
	stateReadSessionTicket
	stateProcessChangeCipherSpec
	stateReadServerFinished
	stateFinishClientHandshake
	stateDone
)

type client13State uint8

const (
	state13ReadHelloRetryRequest client13State = iota
	state13SendSecondClientHello
	state13ReadServerHello
	state13ReadEncryptedExtensions
	state13ReadCertificateRequest
	state13ReadServerCertificate
	state13ReadServerCertificateVerify
	state13ServerCertificateReverify
	state13ReadServerFinished
	state13SendEndOfEarlyData
	state13SendClientEncryptedExtensions
	state13SendClientCertificate
	state13SendClientCertificateVerify
	state13CompleteSecondFlight
	state13Done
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

type handshake struct {
	ssl                    *Conn
	config                 *Config
	wait                   hsWait
	state                  clientState
	state13                client13State
	minVersion, maxVersion uint16

	secret, earlyTrafficSecret                   []byte
	clientHandshakeSecret, serverHandshakeSecret []byte
	clientTrafficSecret0, serverTrafficSecret0   []byte
	extensionsSent                               uint32
	handshakeErr                                 error
	keyShares                                    []keyShare
	preSharedKeys                                []*Session
	transcript                                   transcript
	innerTranscript                              transcript
	innerClientRandom                            [32]byte
	innerExtensionsSent                          uint32
	selectedECHConfig                            *echConfig
	echHPKECtx                                   *hpke.Context
	echRetryConfigs                              []byte
	echAuthenticatedReject                       bool
	cookie, echClientOuter, keyShareBytes        []byte
	peerSigAlgs                                  []uint16
	peerKey                                      []byte
	extensionPermutation                         []uint8
	caNames                                      [][]byte
	peerAvailableTrustAnchors                    []byte
	certificateTypes                             []byte
	peerPubKey                                   *evp.PKey
	newSession, earlySession                     *Session
	newCipher                                    *Cipher
	keyBlock                                     []byte

	handshakeFinalized                       bool
	certRequest, certificateStatusExpected   bool
	inFalseStart, inEarlyData, canEarlyWrite bool
	earlyDataOffered, isEarlyVersion         bool
	ticketExpected, extendedMasterSecret     bool
	peerMatchedTrustAnchor                   bool
	clientVersion                            uint16
	sessionID                                []byte
	greaseSeed                               [greaseSignatureAlgorithm + 1]byte

	ctx context.Context
}
