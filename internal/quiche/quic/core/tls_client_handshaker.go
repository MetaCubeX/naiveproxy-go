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
	tlsHandshaker

	serverID               qcrypto.ServerID
	proofVerifier          qcrypto.ProofVerifier
	verifyContext          *qcrypto.ProofVerifyContext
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
func (h *TLSClientHandshaker) Initialize(serverID qcrypto.ServerID, verifyContext *qcrypto.ProofVerifyContext, cfg *CryptoClientConfig, sslConfig qcrypto.SSLConfig) error {
	if cfg == nil || cfg.TLS == nil || cfg.ProofVerifier == nil {
		return base.ERR_QUIC_HANDSHAKE_FAILED
	}
	h.serverID = serverID
	h.verifyContext = verifyContext
	h.proofVerifier = cfg.ProofVerifier
	h.sessionCache = cfg.SessionCache
	h.verifyResult = ssl.ErrWantCertificateVerify
	h.certVerifyTLSAlert = ssl.SSL_AD_CERTIFICATE_UNKNOWN
	h.expectedSSLError = ssl.ErrWantRead

	if err := h.tlsClientConnection.construct(cfg.TLS, h, sslConfig); err != nil {
		h.closeConnection(qHandshakeFailed, 0, "TLS handshake failed. SSLErrorStack:"+err.Error(), err)
		return h.Err()
	}
	h.getCipher = h.SSL.GetCurrentCipher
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

// CryptoConnect configures the client SSL and advances the handshake.
// A standalone TLS driver can supply the first advance to inspect the
// configured SSL or install transport parameters without a QUIC session.
func (h *TLSClientHandshaker) CryptoConnect(ctx context.Context, advance func(*ssl.Config, *qcrypto.ResumptionState) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	config, sslConfig := h.handshakeConfig, h.sslConfig
	if config == nil {
		return base.ERR_QUIC_HANDSHAKE_FAILED
	}
	// BoringSSL now owns the config until it sheds handshake state.
	h.handshakeConfig = nil
	h.sslConfig = qcrypto.SSLConfig{}

	// The proxy uses RFC v1 and the standard TLS extension codepoint.
	config.PermuteExtensions = true

	h.SSL.SetConnectState()
	if h.serverID.Host != "" && common.IsValidSNI(h.serverID.Host) &&
		h.SSL.SetTLSExtHostName(h.serverID.Host) != nil {
		return base.ERR_QUIC_HANDSHAKE_FAILED
	}
	if !h.setALPN(config) {
		h.closeConnection(qHandshakeFailed, 0, "Client failed to set ALPN", nil)
		return h.Err()
	}
	if h.session != nil {
		if _, ok := h.setTransportParameters(config); !ok {
			h.closeConnection(qHandshakeFailed, 0, "Client failed to set Transport Parameters", nil)
			return h.Err()
		}
	}

	if h.sessionCache != nil {
		h.cachedState = h.sessionCache.Lookup(h.serverID, uint64(time.Now().Unix()))
	}
	if h.cachedState != nil {
		h.SSL.SetSession(h.cachedState.TLSSession)
		if len(h.cachedState.Token) != 0 && h.session != nil {
			h.session.setSourceAddressTokenToSend(h.cachedState.Token)
		}
	}

	config.EnableECHGrease = sslConfig.ECHGreaseEnabled
	config.RejectUnusableECHConfig = sslConfig.RejectUnusableECHConfig
	if len(sslConfig.ECHConfigList) != 0 && !config.SetECHConfigList(sslConfig.ECHConfigList) {
		h.closeConnection(qHandshakeFailed, 0, "Client failed to set ECHConfigList", nil)
		return h.Err()
	}

	if sslConfig.TrustAnchorIDs != nil {
		if config.SetRequestedTrustAnchors(sslConfig.TrustAnchorIDs) != nil {
			h.closeConnection(qHandshakeFailed, 0, "Client failed to set TLS Trust Anchor IDs", nil)
			return h.Err()
		}
	}

	if err := h.SSL.InitQUIC(ctx); err != nil {
		h.closeConnection(qHandshakeFailed, 0, "TLS handshake failed. SSLErrorStack:"+err.Error(), err)
		return h.Err()
	}
	if advance != nil {
		return advance(config, h.cachedState)
	}
	h.AdvanceHandshake()
	return h.Err()
}

func (h *TLSClientHandshaker) verifyCertChain(ctx context.Context, certs [][]byte, outAlert *byte, callback func(error)) (func(), error) {
	h.matchedTrustAnchorID = h.SSL.PeerMatchedTrustAnchor()
	ocspResponse := h.SSL.Get0OCSPResponse()
	sctList := h.SSL.Get0SignedCertTimestampList()
	return h.proofVerifier.VerifyCertChain(ctx, h.serverID.Host, h.serverID.Port, certs, ocspResponse, sctList, h.verifyContext, outAlert, callback)
}

func (h *TLSClientHandshaker) prepareZeroRTTConfig(cachedState *qcrypto.ResumptionState) bool {
	var params *transportParameters
	if cachedState != nil {
		params, _ = cachedState.TransportParams.(*transportParameters)
	}
	if params == nil {
		h.closeConnection(qHandshakeFailed, 0, "Client failed to parse cached Transport Parameters.", nil)
		return false
	}
	if code, _ := h.session.processTransportParameters(params, true); code != qNoError {
		h.closeConnection(qHandshakeFailed, 0, "Client failed to parse cached Transport Parameters.", nil)
		return false
	}
	h.session.onChromiumConfigNegotiated()
	h.earlyState = cachedState.ApplicationState
	if app := h.session.application; app != nil {
		if h.earlyState == nil || !app.ResumeApplicationState(h.earlyState) {
			h.closeConnection(qHandshakeFailed, 0, "Client failed to parse cached application state.", nil)
			return false
		}
	}
	return true
}

func isValidALPN(alpnString string) bool {
	return len(alpnString) <= 255
}

func (h *TLSClientHandshaker) setALPN(config *ssl.Config) bool {
	alpns := h.session.getALPNsToOffer()
	if len(alpns) == 0 {
		return false
	}
	for _, alpnString := range alpns {
		if !isValidALPN(alpnString) {
			return false
		}
	}

	var alpn [1024]byte
	alpnWriter := newWriter(alpn[:])
	success := true
	for _, alpnString := range alpns {
		success = success && alpnWriter.WriteUInt8(uint8(len(alpnString))) &&
			alpnWriter.WriteBytes([]byte(alpnString))
	}
	success = success && config.SetALPNProtos(alpnWriter.Data()) == nil
	if !success {
		return false
	}

	for _, alpnString := range alpns {
		for _, version := range h.session.supportedVersions() {
			if !version.isIETFQuic() || alpnForVersion(version) != alpnString {
				continue
			}
			if !config.AddApplicationSettings(alpnString, nil) {
				return false
			}
			break
		}
	}
	return true
}

func (h *TLSClientHandshaker) setTransportParameters(config *ssl.Config) ([]byte, bool) {
	params := newTransportParameters(IsClient)
	params.versionInformation = &versionInformation{}
	version := createQuicVersionLabel(h.session.version())
	params.versionInformation.chosenVersion = version
	params.versionInformation.otherVersions = append(params.versionInformation.otherVersions, version)
	if !h.session.fillTransportParameters(params) {
		return nil, false
	}
	paramBytes, err := serializeTransportParameters(params, h.session.packetCreator.random)
	return paramBytes, err == nil && config.SetQUICTransportParams(paramBytes)
}

func (h *TLSClientHandshaker) processTransportParameters() (string, bool) {
	s := h.session
	raw := h.SSL.PeerTransportParameters()
	if len(raw) == 0 {
		return "Server's transport parameters are missing", false
	}
	params, err := ParseTransportParameters(IsServer, raw)
	if err != nil {
		return fmt.Sprintf("Unable to parse server's transport parameters: %v", err), false
	}
	h.receivedTransportParams = params
	if versions := params.versionInformation; versions != nil {
		if err := validateChosenVersion(versions.chosenVersion, s.version()); err != nil {
			return err.Error(), false
		}
		// This proxy offers a single version and never retries with a fallback.
		if err := validateServerVersions(versions.otherVersions, s.version(), nil); err != nil {
			return err.Error(), false
		}
	}
	// A stand-alone TLS reference exchange has no session delegate.
	if s == nil {
		return "", true
	}
	if code, details := s.processTransportParameters(params, false); code != qNoError {
		return details, false
	}
	s.onChromiumConfigNegotiated()
	if h.Err() != nil {
		return "Session closed the connection when parsing negotiated config.", false
	}
	return "", true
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

func (h *TLSClientHandshaker) setWriteSecret(level encryptionLevel, cipher *ssl.Cipher, writeSecret []byte) {
	if h.session.err != nil {
		return
	}
	if level == application || level == earlyData {
		h.encryptionEstablished = true
	}
	h.tlsHandshaker.setWriteSecret(level, cipher, writeSecret)
	if level == application {
		h.session.discardOldEncryptionKey(earlyData, h.session.lastReceivedPacketInfo.now)
	}
}

func (h *TLSClientHandshaker) onHandshakeDoneReceived(now time.Time) {
	if !h.oneRTTKeysAvailable() {
		h.session.closeConnection(qHandshakeFailed, "Unexpected handshake done received", sendConnectionClosePacket)
		return
	}
	h.onHandshakeConfirmed(now)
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

func (h *TLSClientHandshaker) finishHandshake() {
	h.fillNegotiatedParams()
	h.earlyAccepted = h.SSL.EarlyDataAccepted()
	if details, ok := h.processTransportParameters(); !ok {
		h.closeConnection(qHandshakeFailed, 0, details, nil)
		return
	}
	receivedALPN := h.SSL.NegotiatedProtocol()
	if receivedALPN == "" {
		h.closeConnection(qHandshakeFailed, 0, "Server did not select ALPN", nil)
		return
	}
	offeredALPNs := h.session.getALPNsToOffer()
	found := false
	for _, alpn := range offeredALPNs {
		if alpn == receivedALPN {
			found = true
			break
		}
	}
	if !found {
		h.closeConnection(qHandshakeFailed, 0, "Client received mismatched ALPN", nil)
		return
	}
	alpsData := h.SSL.PeerApplicationSettings()
	if len(alpsData) > 0 && h.session != nil && h.session.application != nil {
		detail := h.session.application.OnAlpsData(alpsData)
		if detail != "" {
			h.closeConnection(qHandshakeFailed, 0, "Error processing ALPS data: "+detail, nil)
			return
		}
	}
	h.serverSentPadding = h.SSL.ServerSentRequestedPadding()
	h.state = handshakeComplete
	if h.session != nil {
		h.session.onChromiumTLSHandshakeComplete()
	}
}

func (h *TLSClientHandshaker) onEnterEarlyData() {
	h.fillNegotiatedParams()
	if h.session != nil {
		h.prepareZeroRTTConfig(h.cachedState)
	}
}

func (h *TLSClientHandshaker) fillNegotiatedParams() {
	if cipher := h.SSL.GetCurrentCipher(); cipher != nil {
		h.cryptoNegotiatedParams.CipherSuite = cipher.ProtocolID()
	}
	h.cryptoNegotiatedParams.KeyExchangeGroup = h.SSL.CurveID()
	h.cryptoNegotiatedParams.PeerSignatureAlgorithm = h.SSL.PeerSignatureAlgorithm()
	h.cryptoNegotiatedParams.EncryptedClientHello = h.SSL.ECHAccepted()
}

func (h *TLSClientHandshaker) processPostHandshakeMessage() {
	if err := h.SSL.ProcessQUICPostHandshake(); err != nil {
		h.closeConnection(qHandshakeFailed, 0, "Unexpected post-handshake data", err)
	}
}

func (h *TLSClientHandshaker) shouldCloseConnectionOnUnexpectedError(sslError error) bool {
	if sslError != ssl.ErrEarlyDataRejected {
		return true
	}
	h.handleZeroRTTReject()
	return false
}

func (h *TLSClientHandshaker) handleZeroRTTReject() {
	h.encryptionEstablished = false
	if h.session != nil {
		h.session.onZeroRTTRejected()
	}
	h.SSL.ResetEarlyDataReject()
	if h.sessionCache != nil {
		h.sessionCache.ClearEarlyData(h.serverID)
	}
	h.AdvanceHandshake()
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
	caNames := h.SSL.Get0ServerRequestedCAs()
	var certAuthorities []string
	for _, name := range caNames {
		certAuthorities = append(certAuthorities, string(name))
	}
	if h.session.onCertificateRequested(certAuthorities) {
		return ssl.ErrWantX509Lookup
	}
	return nil
}

func (h *TLSClientHandshaker) writeMessage(level encryptionLevel, data []byte) {
	if level == handshake && h.state < handshakeProcessed {
		h.state = handshakeProcessed
	}
	h.tlsHandshaker.writeMessage(level, data)
}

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
func (h *TLSClientHandshaker) Close() {
	if h.proofVerifyCallback != nil {
		h.proofVerifyCallback.cancel()
	}
	if h.SSL != nil {
		h.SSL.CloseQUIC()
	}
	// Release handshake state while the pool can still query the result.
	h.tlsHandshaker = tlsHandshaker{}
	h.tlsClientConnection = tlsClientConnection{}
	h.proofVerifier = nil
	h.verifyContext = nil
	h.sessionCache = nil
	h.cachedState = nil
	h.cachedTLSSessions = [2]*ssl.Session{}
	h.receivedTransportParams = nil
	h.receivedApplicationState = nil
}
