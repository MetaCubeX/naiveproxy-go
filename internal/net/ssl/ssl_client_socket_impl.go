// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/ssl_client_socket_impl.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
)

// A fresh verification uses a positive sentinel. nil is a completed
// verification, and ERR_IO_PENDING means the verifier is still running.
const certVerifyPending base.NetError = 1

type handshakeState uint8

const (
	stateNone handshakeState = iota
	stateHandshake
	stateHandshakeComplete
)

type Conn struct {
	userConnectCallback                 func(error)
	userReadCallback, userWriteCallback func(int, error)
	userReadBuf, userWriteBuf           []byte
	pendingReadError                    error

	serverCert                          *cert.X509Certificate
	serverCertVerifyResult              cert.CertVerifyResult
	completedConnect                    bool
	wasEverUsed                         bool
	context                             *ClientContext
	initialSessionCacheGenerationNumber uint64
	certVerifierRequest                 *cert.Request
	certVerificationResult              error

	ssl                        *bssl.Conn
	streamSocket               *base.HostStream
	transportAdapter           *socketBIOAdapter
	hostAndPort                base.HostPortPair
	sslConfig                  SocketConfig
	nextHandshakeState         handshakeState
	peekComplete, disconnected bool
	usedECHNameOverride        bool
	negotiatedProtocol         string

	falseStart bool
	socketIO
}

var _ ClientSocket = (*Conn)(nil)

const ErrClientAuthCertNeeded = base.ERR_SSL_CLIENT_AUTH_CERT_NEEDED

func hostIsIPAddressNoBrackets(host string) bool {
	_, ok := base.AssignFromIPLiteral(host)
	return ok
}

func getClientSocketFromSSL(tls *bssl.Conn) *Conn {
	return tls.GetExData().(*Conn)
}

// SSLClientSocketImpl::SSLContext is shared for the lifetime of the process.
// Init stores the owning socket in each SSL for the context callbacks.
var clientSSLContext = newSSLContext(!aead.HasAESHardware())

func newSSLContext(noAESHardware bool) *bssl.Context {
	config, err := bssl.NewContext(noAESHardware)
	if err != nil {
		return nil
	}
	config.CertCallback = func(*bssl.Conn) error { return bssl.ErrWantX509Lookup }
	config.ReverifyOnResume = true
	config.CustomVerifyCallback = verifyCertCallback
	config.NewSessionCallback = func(tls *bssl.Conn, session *bssl.Session) {
		getClientSocketFromSSL(tls).newSessionCallback(session)
	}
	config.SetTimeout(60 * 60)
	config.GreaseEnabled = true
	config.GreaseSigAlgs = true
	ConfigureCertificateCompression(config)
	return config
}

func newSSLClientSocket(clientContext *ClientContext, conn *base.HostStream, hostAndPort base.HostPortPair, config SocketConfig) *Conn {
	chromium.Check(clientContext != nil, "SSLClientSocketImpl: missing context")
	return &Conn{
		streamSocket:           conn,
		context:                clientContext,
		serverCertVerifyResult: cert.NewCertVerifyResult(),
		certVerificationResult: certVerifyPending,
		hostAndPort:            hostAndPort,
		sslConfig:              config,
	}
}

// GetECHRetryConfigs is only called on ERR_ECH_NOT_NEGOTIATED.
func (c *Conn) GetECHRetryConfigs() []byte {
	return append([]byte{}, c.ssl.GetECHRetryConfigs()...)
}

func (c *Conn) Connect(ctx context.Context, callback func(error)) error {
	if c.disconnected {
		return net.ErrClosed
	}
	if c.streamSocket == nil {
		return errors.New("naive: missing TLS transport")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if clientSSLContext == nil {
		return base.ERR_UNEXPECTED
	}
	if _, err := c.init(ctx, clientSSLContext); err != nil {
		return err
	}

	c.ssl.SetConnectState()
	c.nextHandshakeState = stateHandshake
	rv := c.doHandshakeLoop(nil)
	if rv != base.ERR_IO_PENDING {
		rv = c.finishHandshake(rv)
	}
	if rv == base.ERR_IO_PENDING && callback != nil {
		c.userConnectCallback = callback
		c.stopWatching = c.context.Runner.WatchCancellation(ctx, c.doConnectCallback)
	}
	return rv
}

func (c *Conn) disconnect() {
	c.disconnected = true
	if c.certVerifierRequest != nil {
		c.certVerifierRequest.Cancel()
		c.certVerifierRequest = nil
	}
	if c.transportAdapter != nil {
		c.transportAdapter.discardBuffers()
	}

	c.cancelConnectCallback()
	c.userReadCallback, c.userWriteCallback = nil, nil
	c.userReadBuf, c.userWriteBuf = nil, nil
	c.closeWriteCallback = nil
	// The host still owns any in-flight ciphertext until its callback.
	if c.ssl != nil {
		c.ssl.Abort()
	}
}

func (c *Conn) IsConnected() bool {
	if !c.completedConnect || c.disconnected {
		return false
	}
	if c.userReadBuf != nil || c.userWriteBuf != nil || c.closeWriteCallback != nil {
		return true
	}
	return c.transportAdapter.isConnected()
}

func (c *Conn) IsConnectedAndIdle() bool {
	if !c.completedConnect || c.disconnected {
		return false
	}
	// ReadIfReady retains only a callback, not a user buffer.
	if c.userReadBuf != nil || c.userWriteBuf != nil || c.closeWriteCallback != nil {
		return false
	}
	// Check unread ciphertext in the transport adapter. SSL_peek may
	// already hold plaintext and the BIO may still be flushing a write.
	if c.transportAdapter.hasPendingReadData() {
		return false
	}
	return c.transportAdapter.isConnectedAndIdle()
}

func (c *Conn) WasEverUsed() bool {
	return c.wasEverUsed
}

func (c *Conn) NegotiatedProtocol() string { return c.negotiatedProtocol }

func (c *Conn) PeerApplicationSettings() []byte {
	if !c.ssl.HasApplicationSettings() {
		return nil
	}
	settings := c.ssl.PeerApplicationSettings()
	if settings == nil {
		// Preserve an explicitly empty ALPS extension as a present value.
		return []byte{}
	}
	return settings
}

func (c *Conn) GetSSLInfo(info *Info) bool {
	*info = Info{CTPolicyCompliance: cert.CTPolicyComplianceDetailsNotAvailable}
	if c.serverCert == nil {
		return false
	}
	info.Cert = c.serverCertVerifyResult.VerifiedCert
	info.UnverifiedCert = c.serverCert
	info.CertStatus = c.serverCertVerifyResult.CertStatus
	info.IsIssuedByKnownRoot = c.serverCertVerifyResult.IsIssuedByKnownRoot
	hashes := c.serverCertVerifyResult.PublicKeyHashes
	info.PublicKeyHashes = append(hashes[:0:0], hashes...)
	info.EncryptedClientHello = c.ssl.ECHAccepted()
	scts := c.serverCertVerifyResult.SCTs
	info.SignedCertificateTimestamps = append(scts[:0:0], scts...)
	info.CTPolicyCompliance = c.serverCertVerifyResult.PolicyCompliance
	info.CRSRootID = c.serverCertVerifyResult.CRSRootID

	cipher := c.ssl.GetCurrentCipher()
	chromium.Check(cipher != nil, "SSLClientSocketImpl: missing current cipher")
	info.KeyExchangeGroup = c.ssl.CurveID()
	info.PeerSignatureAlgorithm = c.ssl.PeerSignatureAlgorithm()
	ConnectionStatusSetCipherSuite(cipher.ProtocolID(), &info.ConnectionStatus)
	ConnectionStatusSetVersion(getNetSSLVersion(c.ssl), &info.ConnectionStatus)
	if c.ssl.DidResume() {
		info.HandshakeType = HandshakeResume
	} else {
		info.HandshakeType = HandshakeFull
	}
	info.EarlyDataAccepted = c.ssl.EarlyDataAccepted()
	info.ServerPaddingRequested = c.sslConfig.ServerPaddingToRequest != nil
	if info.ServerPaddingRequested {
		info.ServerPaddingReceived = c.ssl.ServerSentRequestedPadding()
	}
	return true
}

func (c *Conn) ReadAsync(buf []byte, callback func(int, error)) (int, error) {
	n, rv := c.ReadIfReady(buf, callback)
	if rv == base.ERR_IO_PENDING {
		c.userReadBuf = buf
	}
	return n, rv
}

// ReadIfReady retains only the callback, leaving the caller free to reuse buf.
func (c *Conn) ReadIfReady(buf []byte, callback func(int, error)) (int, error) {
	if len(buf) == 0 || callback == nil {
		return 0, base.ERR_INVALID_ARGUMENT
	}
	if c.disconnected {
		return 0, net.ErrClosed
	}
	if c.userReadCallback != nil {
		return 0, base.ERR_UNEXPECTED
	}
	c.observeIdle = false
	n, rv := c.doPayloadRead(buf)
	if rv == base.ERR_IO_PENDING {
		c.userReadCallback = callback
	} else if n > 0 {
		c.wasEverUsed = true
	}
	return n, rv
}

func (c *Conn) CancelReadIfReady() error {
	// Other pending operations may still depend on the same BIO read.
	c.userReadCallback = nil
	return nil
}

func (c *Conn) WriteAsync(buf []byte, callback func(int, error)) (int, error) {
	if c.disconnected {
		return 0, net.ErrClosed
	}
	if c.userWriteCallback != nil || c.closeWriteCallback != nil {
		return 0, base.ERR_UNEXPECTED
	}
	c.observeIdle = false
	c.userWriteBuf = buf
	n, rv := c.doPayloadWrite()
	if rv == base.ERR_IO_PENDING {
		c.userWriteCallback = callback
		return 0, base.ERR_IO_PENDING
	}
	if rv == nil && n > 0 {
		c.wasEverUsed = true
	}
	c.userWriteBuf = nil
	return n, rv
}

func (c *Conn) onReadReady()  { c.retryAllOperations() }
func (c *Conn) onWriteReady() { c.retryAllOperations() }

// SSLClientSocketImpl::Init. The single-hop proxy uses the default version
// range, does not enable TCP early data, and has no client credential.
func (c *Conn) init(ctx context.Context, defaults *bssl.Context) (*bssl.Config, error) {
	tls, config, err := bssl.NewSSL(defaults)
	if err != nil {
		return nil, base.ERR_UNEXPECTED
	}
	c.ssl = tls
	c.ssl.SetExData(c)

	hostIsIPAddress := hostIsIPAddressNoBrackets(c.hostAndPort.Host)
	if !hostIsIPAddress && c.ssl.SetTLSExtHostName(c.hostAndPort.Host) != nil {
		return nil, base.ERR_UNEXPECTED
	}

	supportedGroups := c.context.GetSupportedGroups(false)
	if config.SetGroupIDs(supportedGroups) != nil {
		return nil, base.ERR_UNEXPECTED
	}
	keyShares := c.context.GetSupportedGroups(true)
	if len(keyShares) != 0 {
		if config.SetClientKeyShares(keyShares) != nil {
			return nil, base.ERR_UNEXPECTED
		}
	}

	if c.isCachingEnabled() {
		c.initialSessionCacheGenerationNumber = c.context.sslClientSessionCache.generationNumber
		session := c.context.sslClientSessionCache.lookup(c.getSessionCacheKey(""))
		if session == nil {
			if peerAddress := peerIP(c.streamSocket); peerAddress != "" {
				session = c.context.sslClientSessionCache.lookup(c.getSessionCacheKey(peerAddress))
			}
		}
		if session != nil {
			c.ssl.SetSession(session)
		}
	}

	c.transportAdapter = newSocketBIOAdapter(c.streamSocket, c)
	c.ssl.SetBIO(ctx, c.transportAdapter)

	versionMin, versionMax := c.context.versionMin, c.context.versionMax
	if versionMin < bssl.TLS12 || versionMax < bssl.TLS12 {
		return nil, base.ERR_UNEXPECTED
	}
	if config.SetMinProtoVersion(versionMin) != nil || config.SetMaxProtoVersion(versionMax) != nil {
		return nil, base.ERR_UNEXPECTED
	}
	// The HTTPS proxy's SSLConfig disables TCP early data, overriding
	// SSL_CTX. TLS 1.2 False Start is configured independently.
	c.ssl.EnableEarlyData = false
	c.ssl.SetOptions(bssl.SSL_OP_LEGACY_SERVER_CONNECT)
	c.ssl.SetMode(bssl.SSL_MODE_CBC_RECORD_SPLITTING | bssl.SSL_MODE_ENABLE_FALSE_START)
	if !config.SetStrictCipherList("ALL:!aPSK:!ECDSA+SHA1:!3DES") {
		return nil, base.ERR_UNEXPECTED
	}

	verifyPrefs := [...]uint16{
		bssl.SignMLDSA44,
		bssl.SignMLDSA65,
		bssl.SignMLDSA87,
		bssl.SignECDSAP256SHA256,
		bssl.SignRSAPSSRSAESHA256,
		bssl.SignRSAPKCS1SHA256,
		bssl.SignECDSAP384SHA384,
		bssl.SignRSAPSSRSAESHA384,
		bssl.SignRSAPKCS1SHA384,
		bssl.SignRSAPSSRSAESHA512,
		bssl.SignRSAPKCS1SHA512,
	}
	if config.SetVerifyAlgorithmPrefs(verifyPrefs[:]) != nil {
		return nil, base.ERR_UNEXPECTED
	}
	config.UseNewALPSCodepoint = true

	if len(c.sslConfig.ALPNProtos) != 0 {
		wireProtos := serializeNextProtos(c.sslConfig.ALPNProtos)
		config.SetALPNProtos(wireProtos)
		for _, proto := range c.sslConfig.ALPNProtos {
			settings, ok := c.sslConfig.ApplicationSettings[proto]
			if ok {
				if !config.AddApplicationSettings(proto, settings) {
					return nil, base.ERR_UNEXPECTED
				}
			}
		}
	}

	config.EnableSCT = true
	config.EnableOCSP = true
	c.ssl.SetRenegotiateMode(bssl.RenegotiateExplicit)
	c.ssl.SetShedHandshakeConfig(true)
	if err := c.configureEch(config); err != nil {
		return nil, err
	}
	config.PermuteExtensions = true
	if c.sslConfig.TrustAnchorIDs != nil {
		if config.SetRequestedTrustAnchors(c.sslConfig.TrustAnchorIDs) != nil {
			return nil, base.ERR_UNEXPECTED
		}
	}
	if c.sslConfig.ServerPaddingToRequest != nil {
		config.SetServerPaddingRequest(*c.sslConfig.ServerPaddingToRequest)
	}

	return config, nil
}

func (c *Conn) doReadCallback(n int, err error) {
	if n > 0 {
		c.wasEverUsed = true
	}
	c.userReadBuf = nil
	callback := c.userReadCallback
	c.userReadCallback = nil
	callback(n, err)
}

func (c *Conn) doWriteCallback(n int, err error) {
	if err == nil && n > 0 {
		c.wasEverUsed = true
	}
	c.userWriteBuf = nil
	callback := c.userWriteCallback
	c.userWriteCallback = nil
	callback(n, err)
}

func (c *Conn) doHandshake() error {
	rv := c.ssl.Handshake()
	if rv != nil {
		if rv == bssl.ErrWantX509Lookup {
			return ErrClientAuthCertNeeded
		}
		if rv == bssl.ErrWantCertificateVerify {
			c.nextHandshakeState = stateHandshake
			return base.ERR_IO_PENDING
		}
		netError := mapLastOpenSSLError(rv)
		if netError == base.ERR_IO_PENDING {
			c.nextHandshakeState = stateHandshake
			return base.ERR_IO_PENDING
		}
		// Keep the BoringSSL diagnostic alongside the result used by SSLConnectJob.
		if netError != base.ERR_FAILED && netError != base.ERR_ABORTED && !errors.Is(rv, netError) {
			rv = fmt.Errorf("%w: %w", netError, rv)
		}
	}
	c.nextHandshakeState = stateHandshakeComplete
	return rv
}

func (c *Conn) doHandshakeComplete(result error) error {
	if result != nil {
		return result
	}
	// The ECH public name authenticates retry configs only. BoringSSL must
	// reject the handshake before this connection can carry origin data.
	chromium.Check(!c.usedECHNameOverride, "SSLClientSocketImpl: completed handshake with ECH name override")
	if proto := c.ssl.NegotiatedProtocol(); len(proto) > 0 {
		c.negotiatedProtocol = nextProtoFromString(proto)
	}
	// CreateProxyParams calls ConfigureAlpn with renego_allowed=false for
	// every proxy protocol, including the no-ALPN fallback.
	c.ssl.SetRenegotiateMode(bssl.RenegotiateNever)
	// GetSSLInfo requires the peer certificate and the current cipher.
	var info Info
	chromium.Check(c.GetSSLInfo(&info), "SSLClientSocketImpl: incomplete session after handshake")
	c.falseStart = c.ssl.Version() < bssl.TLS13 && !c.ssl.DidResume() && c.ssl.InFalseStart()
	c.completedConnect = true
	c.nextHandshakeState = stateNone
	c.context.Runner.PostTask(c.postHandshakePeek)
	return nil
}

func verifyCertCallback(ctx context.Context, tls *bssl.Conn, _ *byte) error {
	socket := getClientSocketFromSSL(tls)
	return socket.verifyCert(ctx, tls.Get0PeerCertificates())
}

func (c *Conn) verifyCert(ctx context.Context, chain [][]byte) error {
	// The request controls cancellation. The result controls callback
	// re-entry, including another BIO wake-up while verification is pending.
	if c.certVerificationResult != certVerifyPending {
		return c.handleVerifyResult()
	}
	chromium.Check(c.serverCert == nil, "SSLClientSocketImpl: duplicate server certificate")
	c.serverCert = cert.CreateX509CertificateFromBuffers(chain)
	if c.serverCert == nil {
		return base.ERR_SSL_SERVER_CERT_BAD_FORMAT
	}
	if c.context.certVerifier == nil {
		return errors.New("naive: missing certificate verifier")
	}
	// A rejection authenticates only the retry configs, never a tunnel.
	hostname := c.hostAndPort.Host
	echNameOverride := c.ssl.GetECHNameOverride()
	if echNameOverride != "" {
		c.usedECHNameOverride = true
		if hostIsIPAddressNoBrackets(echNameOverride) {
			return base.ERR_ECH_FALLBACK_CERTIFICATE_INVALID
		}
		hostname = echNameOverride
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ocspResponse := c.ssl.Get0OCSPResponse()
	sctList := c.ssl.Get0SignedCertTimestampList()
	params := cert.NewRequestParams(c.serverCert, hostname, c.sslConfig.GetCertVerifyFlags(), ocspResponse, sctList)
	c.certVerifierRequest, c.certVerificationResult = c.context.certVerifier.Verify(
		c.context.Runner, params, &c.serverCertVerifyResult, c.onVerifyComplete, c.context.certificateTime)
	return c.handleVerifyResult()
}

func (c *Conn) onVerifyComplete(result error) {
	c.certVerificationResult = result
	c.onHandshakeIOComplete(nil)
}

func (c *Conn) handleVerifyResult() error {
	if c.certVerificationResult == base.ERR_IO_PENDING {
		return bssl.ErrWantCertificateVerify
	}
	result := c.certVerificationResult
	c.certVerificationResult = certVerifyPending
	c.certVerifierRequest = nil
	// Naive disables the transport security preload list in build.sh.
	// Its proxy session has no dynamic pins or SCT auditing delegate.
	var code base.NetError
	if errors.As(result, &code) && base.IsCertificateError(code) {
		if c.ssl.GetECHNameOverride() != "" {
			return base.ERR_ECH_FALLBACK_CERTIFICATE_INVALID
		}
	}
	return result
}

func (c *Conn) doConnectCallback(rv error) {
	if callback := c.userConnectCallback; callback != nil {
		c.cancelConnectCallback()
		callback(rv)
	}
}

func (c *Conn) onHandshakeIOComplete(result error) {
	rv := c.doHandshakeLoop(result)
	if rv != base.ERR_IO_PENDING {
		if rv = c.finishHandshake(rv); rv != base.ERR_IO_PENDING {
			c.doConnectCallback(rv)
		}
	}
}

func (c *Conn) doHandshakeLoop(lastIOResult error) error {
	rv := lastIOResult
	for {
		state := c.nextHandshakeState
		c.nextHandshakeState = stateNone
		switch state {
		case stateHandshake:
			rv = c.doHandshake()
		case stateHandshakeComplete:
			rv = c.doHandshakeComplete(rv)
		default:
			return base.ERR_UNEXPECTED
		}
		if rv == base.ERR_IO_PENDING || c.nextHandshakeState == stateNone {
			return rv
		}
	}
}

func (c *Conn) doPayloadRead(buf []byte) (int, error) {
	if c.pendingReadError != nil {
		rv := c.pendingReadError
		c.pendingReadError = nil
		return 0, rv
	}

	availableBuffer := buf
	var sslRet int
	var sslErr error
	for {
		sslRet, sslErr = c.ssl.Read(availableBuffer)
		if sslRet > 0 {
			availableBuffer = availableBuffer[sslRet:]
		}
		// Renegotiation is disabled on a proxy connection.
		if len(availableBuffer) == 0 || sslRet <= 0 || !c.transportAdapter.hasPendingReadData() {
			break
		}
	}

	if sslRet <= 0 {
		if sslErr == io.EOF {
			c.pendingReadError = io.EOF
		} else if sslErr == bssl.ErrWantX509Lookup {
			c.pendingReadError = ErrClientAuthCertNeeded
		} else {
			c.pendingReadError = mapPayloadError(sslErr)
		}
		// DoPayloadRead treats ERR_CONNECTION_CLOSED as EOF even without
		// close_notify. A host may wrap the close in a net.OpError or end
		// in the middle of a TLS record.
		if c.pendingReadError != base.ERR_IO_PENDING && base.MapSystemError(c.pendingReadError) == base.ERR_CONNECTION_CLOSED {
			c.pendingReadError = io.EOF
		}
	}

	var n int
	var rv error
	if len(availableBuffer) < len(buf) {
		// Return the prefix now. Only a final result survives until the
		// next read, which must try SSL_read again after a BIO wait.
		n = len(buf) - len(availableBuffer)
		if c.pendingReadError == base.ERR_IO_PENDING {
			c.pendingReadError = nil
		}
	} else {
		rv = c.pendingReadError
		c.pendingReadError = nil
	}
	return n, rv
}

func (c *Conn) doPayloadWrite() (int, error) {
	rv, sslErr := c.ssl.Write(c.userWriteBuf)
	if sslErr == nil {
		chromium.Check(rv <= len(c.userWriteBuf), "SSLClientSocketImpl: excess bytes written")
		return rv, nil
	}
	return 0, mapPayloadError(sslErr)
}

func (c *Conn) doPeek() {
	if !c.completedConnect {
		return
	}
	// TCP early data is disabled. SSL_peek completes a False Start
	// handshake before it leaves the first application byte buffered.
	if c.sslConfig.disablePostHandshakePeekForTesting || c.peekComplete {
		return
	}
	var b [1]byte
	_, sslErr := c.ssl.Peek(b[:])
	if sslErr != bssl.ErrWantRead && sslErr != bssl.ErrWantWrite {
		c.peekComplete = true
	}
}

func (c *Conn) retryAllOperations() {
	if c.disconnected {
		return
	}
	if c.nextHandshakeState == stateHandshake {
		c.onHandshakeIOComplete(nil)
	}
	if c.disconnected || c.connectErr != nil {
		return
	}

	c.postHandshakePeek()

	rvRead, errRead := 0, error(base.ERR_IO_PENDING)
	rvWrite, errWrite := 0, error(base.ERR_IO_PENDING)
	if c.userReadBuf != nil {
		rvRead, errRead = c.doPayloadRead(c.userReadBuf)
	} else if c.userReadCallback != nil {
		errRead = nil
	}
	if c.userWriteBuf != nil {
		rvWrite, errWrite = c.doPayloadWrite()
	}

	if errRead != base.ERR_IO_PENDING {
		c.doReadCallback(rvRead, errRead)
	}
	// The read callback may have disconnected the socket.
	if c.disconnected {
		return
	}
	if errWrite != base.ERR_IO_PENDING {
		c.doWriteCallback(rvWrite, errWrite)
	}
}

func (c *Conn) newSessionCallback(session *bssl.Session) {
	if !c.isCachingEnabled() {
		return
	}
	var ipAddr string
	if session.Get0Cipher().KeyExchangeNID() == bssl.NIDKXRSA {
		ipAddr = peerIP(c.streamSocket)
		if ipAddr == "" {
			return
		}
	}

	c.context.sslClientSessionCache.insert(c.initialSessionCacheGenerationNumber, c.getSessionCacheKey(ipAddr), session)
}

func (c *Conn) getSessionCacheKey(destIPAddress string) sessionKey {
	return sessionKey{
		server:                  c.hostAndPort,
		destIP:                  destIPAddress,
		networkAnonymizationKey: c.sslConfig.NetworkAnonymizationKey,
	}
}

func (c *Conn) isCachingEnabled() bool {
	return c.context.sslClientSessionCache != nil
}

func mapLastOpenSSLError(err error) base.NetError {
	netError, reason := mapOpenSSLErrorWithDetails(err)
	// A CertificateRequest stops the proxy handshake at the certificate
	// callback. No client certificate was requested on this path.
	if reason == bssl.SSL_R_TLSV1_ALERT_ACCESS_DENIED {
		netError = base.ERR_SSL_PROTOCOL_ERROR
	}
	if reason == bssl.SSL_R_NO_COMMON_SIGNATURE_ALGORITHMS {
		netError = base.ERR_SSL_CLIENT_AUTH_NO_COMMON_ALGORITHMS
	}
	return netError
}

func (c *Conn) configureEch(config *bssl.Config) error {
	switch c.context.getEchMode(c.hostAndPort.Host) {
	case base.EchDisabled:
		return nil
	case base.EchStrict:
		if len(c.sslConfig.ECHConfigList) == 0 {
			return base.ERR_STRICT_ECH_REQUIRED
		}
		config.RejectUnusableECHConfig = true
		fallthrough
	case base.EchOpportunistic:
		config.EnableECHGrease = true
		if len(c.sslConfig.ECHConfigList) != 0 {
			if !config.SetECHConfigList(c.sslConfig.ECHConfigList) {
				return base.ERR_INVALID_ECH_CONFIG_LIST
			}
		}
	}
	return nil
}
