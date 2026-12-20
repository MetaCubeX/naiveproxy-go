// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/internal.h and ssl/ssl_lib.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"context"
	"io"
	"sync"
	"sync/atomic"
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
	VerifyPeer                             func(ctx context.Context, chain [][]byte, ocsp, scts []byte) error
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
	ClientCertRequested                    func() error
	NoAESHardware                          bool
}

// Context holds SSL_CTX defaults. Finish configuring it before publishing it
// to connections. SSL_new copies the selected Config defaults, while the
// compression registry, cache policy, and clock remain shared.
type Context struct {
	Config
	CertCompression                                        []CertCompression
	SessionTimeout, sessionPSKDHETimeout                   uint32
	Now                                                    func() time.Time
	ReverifyOnResume                                       bool
	GreaseEnabled, GreaseSigAlgs                           bool
	LegacyServerConnect, EnableFalseStart, EnableEarlyData bool
}

// ssl_shutdown_t from ssl/internal.h. Close can interrupt a BIO write,
// so the write half stores this state atomically.
const (
	shutdownNone uint32 = iota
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
	readShutdown                                        uint32
	writeShutdown                                       atomic.Uint32
	readErr                                             error
	readLevel, writeLevel                               EncryptionLevel
	version                                             uint16
	emptyRecordCount, warningAlertCount, keyUpdateCount uint8
	hasMessage                                          bool
	handshakeComplete                                   atomic.Bool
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

// SSLImpl embeds the client SSL3_STATE. The TCP adapter supplies both BIOs.
type connection struct {
	config    *Config
	transport io.ReadWriter
	ssl3State
	session                                                *Session
	ctx                                                    *Context
	hostname                                               string
	LegacyServerConnect, EnableFalseStart, EnableEarlyData bool
	// Bind the session callback to this SSL's owner, like SSL_set_ex_data.
	NewSession      func(*Session)
	quic            QUICMethod
	handshakeFunc   func(*handshake) (hsWait, error)
	renegotiateMode RenegotiateMode

	// Outbound TCP can enter False Start while the reader finishes the
	// handshake. Keep the write permission alive across handshake teardown.
	canEarlyWrite        atomic.Bool
	readMu, writeMu      sync.Mutex
	sealMu               sync.Mutex
	pendingWriteBorrowed bool
	writeErr             error
}

func (c *connection) isQUIC() bool { return c.quic != nil }

func (c *connection) InEarlyData() bool {
	// Only QUIC enables early data. Concurrent TCP getters need not touch hs.
	return c.isQUIC() && c.hs != nil && c.hs.inEarlyData
}

func (c *connection) NegotiatedProtocol() string {
	if c.InEarlyData() {
		return c.hs.earlySession.earlyALPN
	}
	return c.alpn
}

func (c *connection) HasApplicationSettings() bool {
	session := c.GetSession()
	return session != nil && session.hasApplicationSettings
}

func (c *connection) PeerApplicationSettings() []byte {
	session := c.GetSession()
	if session == nil {
		return nil
	}
	return bytes.Clone(session.peerApplicationSettings)
}

func (c *connection) DidResume() bool { return c.sessionReused || c.InEarlyData() }

// SSL_version reports the predicted version until a 0-RTT rejection has
// been acknowledged. Early data is enabled only on the QUIC sequence.
func (c *connection) Version() uint16 {
	if c.InEarlyData() {
		return c.hs.earlySession.version
	}
	if c.version != 0 {
		return c.version
	}
	// The historical API default differs from the initial record version.
	return TLS12
}

func (c *connection) GetCurrentCipher() *cipherSuite {
	session := c.GetSession()
	if session == nil {
		return nil
	}
	return session.suite
}

func (c *connection) HandshakeComplete() bool { return c.handshakeComplete.Load() }
func (c *connection) EarlyDataAccepted() bool { return c.earlyDataAccepted }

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
	ssl                    *connection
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
	newCipher                                    *cipherSuite
	keyBlock                                     []byte

	handshakeFinalized                                          bool
	certRequest, certificateStatusExpected                      bool
	inFalseStart, inEarlyData, earlyDataOffered, isEarlyVersion bool
	ticketExpected, extendedMasterSecret                        bool
	peerMatchedTrustAnchor                                      bool
	clientVersion                                               uint16
	sessionID                                                   []byte
	greaseSeed                                                  [greaseSignatureAlgorithm + 1]byte

	ctx context.Context
}
