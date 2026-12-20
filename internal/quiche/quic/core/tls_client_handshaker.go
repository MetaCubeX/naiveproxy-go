// Copyright (c) 2017 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/tls_client_handshaker.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

// TLSClientHandshaker owns QUIC resumption state. All TLS and session
// callbacks run on the connection sequence.
type TLSClientHandshaker struct {
	// TlsHandshaker
	proofVerifyCallback            <-chan error
	proofVerifyCancel              context.CancelFunc
	verifyResult                   error
	expectedSSLError               error
	parserError                    *ConnectionError
	latestReadSecret               []byte
	latestWriteSecret              []byte
	oneRTTReadHeaderProtectionKey  []byte
	oneRTTWriteHeaderProtectionKey []byte
	lastTLSAlert                   *tlsAlert

	// TlsClientHandshaker
	session                *Session
	serverID               qcrypto.ServerID
	proofVerifier          qcrypto.VerifyPeerAsync
	sessionCache           *qcrypto.ClientSessionCache
	state                  handshakeState
	encryptionEstablished  bool
	initialKeysDropped     bool
	cryptoNegotiatedParams qcrypto.NegotiatedParameters
	cachedState            *qcrypto.ResumptionState
	tlsClientConnection
	cachedTLSSessions        [2]*ssl.Session
	receivedTransportParams  *transportParameters
	receivedApplicationState []byte
	matchedTrustAnchorID     bool
	serverSentPadding        bool

	// The Go HTTP/3 handle observes these after the TLS callbacks return.
	earlyAccepted bool
	earlyState    []byte
}

// TlsClientHandshaker constructs its TlsClientConnection before applying
// the group preferences, client key shares and ALPS codepoint to SSL.
func (h *TLSClientHandshaker) Initialize(cfg *qcrypto.ClientConfig, callbacks ssl.QUICMethod) error {
	if cfg == nil || cfg.TLS == nil || cfg.VerifyPeerAsync == nil || callbacks == nil {
		return base.ERR_QUIC_HANDSHAKE_FAILED
	}
	h.serverID = cfg.ServerID
	h.proofVerifier = cfg.VerifyPeerAsync
	h.sessionCache = cfg.SessionCache
	h.verifyResult = ssl.ErrWantCertificateVerify
	h.expectedSSLError = ssl.ErrWantRead

	if err := h.tlsClientConnection.construct(cfg.TLS, h, callbacks, cfg.SSLConfig); err != nil {
		return h.tlsError(err)
	}
	config := h.handshakeConfig
	if len(cfg.PreferredGroups) != 0 {
		config.SetGroupIDs(cfg.PreferredGroups)
	}
	if len(cfg.ClientKeyShares) != 0 {
		config.SetClientKeyShares(cfg.ClientKeyShares)
	}
	config.UseNewALPSCodepoint = cfg.ALPSUseNewCodepoint
	return nil
}

func (h *TLSClientHandshaker) cryptoConnect(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// QuicChromiumClientSession::CryptoConnect checks strict ECH before
	// the TLS stream consumes any cached session or address token.
	if h.sslConfig.RejectUnusableECHConfig && len(h.sslConfig.ECHConfigList) == 0 {
		return base.ERR_STRICT_ECH_REQUIRED
	}
	if _, _, err := h.ConfigureSSL(nil); err != nil {
		return err
	}
	return h.Start(ctx)
}

// ConfigureSSL is the setup part of CryptoConnect. Standalone exchanges
// may supply serialized transport parameters before calling Start.
func (h *TLSClientHandshaker) ConfigureSSL(params []byte) (*ssl.Config, *qcrypto.ResumptionState, error) {
	config, sslConfig := h.handshakeConfig, h.sslConfig
	if config == nil {
		return nil, nil, base.ERR_QUIC_HANDSHAKE_FAILED
	}
	// BoringSSL now owns the config until it sheds handshake state.
	h.handshakeConfig = nil
	h.sslConfig = qcrypto.SSLConfig{}

	config.PermuteExtensions = true
	h.SetConnectState()
	if name := h.serverID.Host; name != "" && common.IsValidSNI(name) && !h.SetTLSExtHostName(name) {
		return nil, nil, base.ERR_QUIC_HANDSHAKE_FAILED
	}
	if !SetALPN(config) {
		return nil, nil, newConnectionCloseFrame(qHandshakeFailed, 0, "Client failed to set ALPN", 0)
	}
	var err error
	if params == nil && h.session != nil {
		params, err = h.setTransportParameters()
	}
	if err != nil || params == nil || !config.SetQUICTransportParams(params) {
		return nil, nil, newConnectionCloseFrame(qHandshakeFailed, 0, "Client failed to set Transport Parameters", 0)
	}

	h.cachedState = nil
	if h.sessionCache != nil {
		h.cachedState = h.sessionCache.Lookup(h.serverID, uint64(time.Now().Unix()))
	}
	if h.cachedState != nil {
		h.SetSession(h.cachedState.TLSSession)
		if h.session != nil && len(h.cachedState.Token) != 0 {
			h.session.setSourceAddressTokenToSend(h.cachedState.Token)
		}
	}
	config.EnableECHGrease = sslConfig.ECHGreaseEnabled
	config.RejectUnusableECHConfig = sslConfig.RejectUnusableECHConfig
	if list := sslConfig.ECHConfigList; len(list) != 0 && !config.SetECHConfigList(list) {
		return nil, nil, newConnectionCloseFrame(qHandshakeFailed, 0, "Client failed to set ECHConfigList", 0)
	}
	if ids := sslConfig.TrustAnchorIDs; ids != nil && !config.SetRequestedTrustAnchors(ids) {
		return nil, nil, newConnectionCloseFrame(qHandshakeFailed, 0, "Client failed to set TLS Trust Anchor IDs", 0)
	}
	return config, h.cachedState, nil
}

// Start installs the Go cancellation context before the first SSL_do_handshake.
func (h *TLSClientHandshaker) Start(ctx context.Context) error {
	if err := h.Init(ctx); err != nil {
		return h.tlsError(err)
	}
	return h.advanceHandshake()
}

func (h *TLSClientHandshaker) prepareZeroRTTConfig(cachedState *qcrypto.ResumptionState) error {
	if cachedState == nil {
		return newConnectionCloseFrame(qHandshakeFailed, 0, "Client failed to parse cached Transport Parameters.", 0)
	}
	params, _ := cachedState.TransportParams.(*transportParameters)
	if params == nil || h.session.processTransportParameters(params, true) != nil {
		return newConnectionCloseFrame(qHandshakeFailed, 0, "Client failed to parse cached Transport Parameters.", 0)
	}
	if err := h.session.onChromiumConfigNegotiated(); err != nil {
		return err
	}
	h.earlyState = cachedState.ApplicationState
	if app := h.session.application; app != nil {
		if h.earlyState == nil || !app.ResumeApplicationState(h.earlyState) {
			return newConnectionCloseFrame(qHandshakeFailed, 0, "Client failed to parse cached application state.", 0)
		}
	}
	return nil
}

// SetALPN implements TlsClientHandshaker::SetAlpn. QuicSession::GetAlpnsToOffer
// returns the ALPN of the connection version. This client offers only RFC v1.
func SetALPN(config *ssl.Config) bool {
	alpns := [...]string{alpnForVersion(supportedQuicVersionForProxying)}
	for _, alpnString := range alpns {
		if len(alpnString) > 255 {
			return false
		}
	}
	var alpn [1024]byte
	alpnWriter := newWriter(alpn[:])
	for _, alpnString := range alpns {
		if !alpnWriter.WriteUInt8(uint8(len(alpnString))) || !alpnWriter.WriteBytes([]byte(alpnString)) {
			return false
		}
	}
	if config.SetALPNProtos(alpnWriter.Data()) != 0 {
		return false
	}

	for _, alpnString := range alpns {
		if !config.AddApplicationSettings(alpnString, nil) {
			return false
		}
	}
	return true
}

func (h *TLSClientHandshaker) setTransportParameters() ([]byte, error) {
	params := newTransportParameters(false)
	params.versionInformation = &versionInformation{}
	version := createQuicVersionLabel(supportedQuicVersionForProxying)
	params.versionInformation.chosenVersion = version
	params.versionInformation.otherVersions = append(params.versionInformation.otherVersions, version)
	h.session.fillTransportParameters(params)
	return serializeTransportParameters(params, h.session.creator.random)
}

func (h *TLSClientHandshaker) processTransportParameters() error {
	s := h.session
	raw := h.PeerTransportParameters()
	if len(raw) == 0 {
		return newConnectionCloseFrame(qHandshakeFailed, 0, "Server's transport parameters are missing", 0)
	}
	params, err := ParseTransportParameters(raw, true)
	if err != nil {
		return newConnectionCloseFrame(qHandshakeFailed, 0, fmt.Sprintf("Unable to parse server's transport parameters: %v", err), 0)
	}
	h.receivedTransportParams = params
	if versions := params.versionInformation; versions != nil {
		if err := validateChosenVersion(versions.chosenVersion, supportedQuicVersionForProxying); err != nil {
			return newConnectionCloseFrame(qHandshakeFailed, 0, err.Error(), 0)
		}
		// This proxy offers a single version and never retries with a fallback.
		if err := validateServerVersions(versions.otherVersions, supportedQuicVersionForProxying, nil); err != nil {
			return newConnectionCloseFrame(qHandshakeFailed, 0, err.Error(), 0)
		}
	}
	// A stand-alone TLS reference exchange has no session delegate.
	if s == nil {
		return nil
	}
	if err := s.processTransportParameters(params, false); err != nil {
		return newConnectionCloseFrame(qHandshakeFailed, 0, err.Error(), 0)
	}
	return s.onChromiumConfigNegotiated()
}

func (h *TLSClientHandshaker) isCryptoFrameExpectedForEncryptionLevel(level encryptionLevel) bool {
	return level != earlyData
}

func (h *TLSClientHandshaker) getEncryptionLevelToSendCryptoDataOfSpace(space packetNumberSpace) encryptionLevel {
	switch space {
	case initialData:
		return initial
	case handshakeData:
		return handshake
	default:
		return levelCount
	}
}

func (h *TLSClientHandshaker) oneRTTKeysAvailable() bool { return h.state >= handshakeComplete }

func (h *TLSClientHandshaker) onHandshakePacketSent(now time.Time) {
	if h.initialKeysDropped {
		return
	}
	h.initialKeysDropped = true
	h.session.discardOldEncryptionKey(initial, now)
	h.session.discardOldDecryptionKey(initial)
}

func (h *TLSClientHandshaker) SetWriteSecret(level ssl.EncryptionLevel, suite uint16, writeSecret []byte) error {
	if h.session.err != nil {
		return h.session.err
	}
	encryptionLevel := quicLevel(level)
	if encryptionLevel == application || encryptionLevel == earlyData {
		h.encryptionEstablished = true
	}
	if err := h.setWriteSecret(encryptionLevel, suite, writeSecret); err != nil {
		return err
	}
	if encryptionLevel == application {
		h.session.discardOldEncryptionKey(earlyData, h.session.lastReceivedPacketInfo.now)
	}
	return nil
}

func (h *TLSClientHandshaker) onHandshakeDoneReceived(now time.Time) error {
	if !h.oneRTTKeysAvailable() {
		return newConnectionCloseFrame(qHandshakeFailed, 0, "Unexpected handshake done received", fHandshakeDone)
	}
	h.onHandshakeConfirmed(now)
	return nil
}

func (h *TLSClientHandshaker) OnNewTokenReceived(token []byte) {
	if len(token) == 0 {
		return
	}
	if h.sessionCache != nil {
		h.sessionCache.OnNewTokenReceived(h.serverID, token)
	}
}

func (h *TLSClientHandshaker) onHandshakeConfirmed(now time.Time) {
	s := h.session
	if h.state >= handshakeConfirmed {
		return
	}
	h.state = handshakeConfirmed
	s.discardOldEncryptionKey(handshake, now)
	s.discardOldDecryptionKey(handshake)
}

func (h *TLSClientHandshaker) finishHandshake() error {
	h.fillNegotiatedParams()
	h.earlyAccepted = h.EarlyDataAccepted()
	if err := h.processTransportParameters(); err != nil {
		return err
	}
	receivedALPN := h.NegotiatedProtocol()
	if receivedALPN == "" {
		return newConnectionCloseFrame(qHandshakeFailed, 0, "Server did not select ALPN", 0)
	}
	if receivedALPN != alpnForVersion(supportedQuicVersionForProxying) {
		return newConnectionCloseFrame(qHandshakeFailed, 0, "Client received mismatched ALPN", 0)
	}
	alpsData := h.PeerApplicationSettings()
	if len(alpsData) > 0 && h.session != nil {
		if err := h.session.onAlpsData(alpsData); err != nil {
			return err
		}
	}
	h.serverSentPadding = h.ServerSentRequestedPadding()
	h.state = handshakeComplete
	if h.session != nil {
		h.session.onChromiumTLSHandshakeComplete()
	}
	return nil
}

func (h *TLSClientHandshaker) onEnterEarlyData() error {
	h.fillNegotiatedParams()
	if h.session == nil {
		return nil
	}
	if err := h.prepareZeroRTTConfig(h.cachedState); err != nil {
		return err
	}
	close(h.session.ready)
	return nil
}

func (h *TLSClientHandshaker) fillNegotiatedParams() {
	if cipher := h.CipherSuite(); cipher != 0 {
		h.cryptoNegotiatedParams.CipherSuite = cipher
	}
	h.cryptoNegotiatedParams.KeyExchangeGroup = h.CurveID()
	h.cryptoNegotiatedParams.PeerSignatureAlgorithm = h.PeerSignatureAlgorithm()
	h.cryptoNegotiatedParams.EncryptedClientHello = h.ECHAccepted()
}

func (h *TLSClientHandshaker) processPostHandshakeMessage() error {
	if err := h.ProcessQUICPostHandshake(); err != nil {
		e := newConnectionCloseFrame(qHandshakeFailed, 0, "Unexpected post-handshake data", 0)
		e.cause = err
		return e
	}
	return nil
}

func (h *TLSClientHandshaker) handleZeroRTTReject() error {
	h.encryptionEstablished = false
	if h.session != nil {
		h.session.onZeroRTTRejected()
	}
	h.ResetEarlyDataReject()
	if h.sessionCache != nil {
		h.sessionCache.ClearEarlyData(h.serverID)
	}
	return h.advanceHandshake()
}

func (h *TLSClientHandshaker) insertSession(session *ssl.Session) {
	if h.receivedTransportParams == nil {
		return
	}
	if h.sessionCache == nil {
		return
	}
	// HTTP/3 always has application state, but its SETTINGS can arrive
	// after NewSessionTicket. Retain the two most recent tickets.
	if h.receivedApplicationState == nil {
		if h.cachedTLSSessions[0] != nil {
			h.cachedTLSSessions[1] = h.cachedTLSSessions[0]
		}
		h.cachedTLSSessions[0] = session
		return
	}
	h.sessionCache.Insert(h.serverID, session, h.receivedTransportParams, h.receivedApplicationState)
}

// OnClientCertRequested. This outbound never preinstalls a client chain.
// Copy each requested CA before handing the list to the proof handler.
func (h *TLSClientHandshaker) onClientCertRequested() error {
	caNames := h.Get0ServerRequestedCAs()
	var certAuthorities []string
	for _, name := range caNames {
		certAuthorities = append(certAuthorities, string(name))
	}
	if h.session.onCertificateRequested(certAuthorities) {
		return ssl.ErrWantX509Lookup
	}
	return nil
}

// QuicChromiumClientSession inherits ProofHandler's default implementation.
// It does not suspend the handshake to supply a certificate.
func (*Session) onCertificateRequested([]string) bool { return false }

func (h *TLSClientHandshaker) SetServerApplicationStateForResumption(applicationState []byte) {
	h.receivedApplicationState = bytes.Clone(applicationState)
	if h.sessionCache != nil && h.cachedTLSSessions[0] != nil {
		if h.cachedTLSSessions[1] != nil {
			h.sessionCache.Insert(h.serverID, h.cachedTLSSessions[1], h.receivedTransportParams, h.receivedApplicationState)
		}
		h.sessionCache.Insert(h.serverID, h.cachedTLSSessions[0], h.receivedTransportParams, h.receivedApplicationState)
		h.cachedTLSSessions = [2]*ssl.Session{}
	}
}

// Close also covers cancellation between construction and CryptoConnect.
func (h *TLSClientHandshaker) Close() error {
	if h.proofVerifyCallback != nil {
		h.proofVerifyCancel()
		h.proofVerifyCallback = nil
		h.proofVerifyCancel = nil
	}
	h.proofVerifier = nil
	h.verifyResult = nil
	if h.QUICConn != nil {
		_ = h.QUICConn.Close()
	}
	h.tlsClientConnection = tlsClientConnection{}
	h.sessionCache = nil
	h.cachedState = nil
	h.parserError = nil
	h.lastTLSAlert = nil
	h.cachedTLSSessions = [2]*ssl.Session{}
	h.receivedTransportParams = nil
	h.receivedApplicationState = nil
	h.latestReadSecret = nil
	h.latestWriteSecret = nil
	h.oneRTTReadHeaderProtectionKey = nil
	h.oneRTTWriteHeaderProtectionKey = nil
	return nil
}
