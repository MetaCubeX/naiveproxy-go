// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/ssl_client_socket_impl.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"context"
	"errors"
	"io"
	"net"

	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
)

type handshakeState uint8

const (
	stateNone handshakeState = iota
	stateHandshake
	stateHandshakeComplete
)

type Conn struct {
	userReadCallback    func(error)
	userRead, userWrite socketOperation
	pendingReadErr      error

	serverCertSeen                      bool
	completedConnect                    bool
	wasEverUsed                         bool
	context                             *ClientContext
	initialSessionCacheGenerationNumber uint64
	certVerifierRequest                 context.CancelFunc
	certVerificationResult              error

	tls                                *bssl.Conn
	bio                                *socketBIOAdapter
	hostAndPort                        base.HostPortPair
	sslConfig                          SocketConfig
	disablePostHandshakePeekForTesting bool
	nextHandshakeState                 handshakeState
	peekComplete, closed               bool
	negotiatedProtocol                 string

	falseStart bool
	socketIO
}

var _ net.Conn = (*Conn)(nil)

const ErrClientAuthCertNeeded = base.ERR_SSL_CLIENT_AUTH_CERT_NEEDED

func hostIsIPAddressNoBrackets(host string) bool {
	_, ok := base.AssignFromIPLiteral(host)
	return ok
}

// SSLClientSocketImpl::SSLContext is shared for the lifetime of the process.
// Init binds callbacks on the individual SSL, like SSL_set_ex_data.
var clientSSLContext = newSSLContext(!defaultAESHardware())

func newSSLContext(noAESHardware bool) *bssl.Context {
	config, err := bssl.NewContext(noAESHardware)
	if err != nil {
		return nil
	}
	config.ClientCertRequested = func() error { return bssl.ErrWantX509Lookup }
	config.ReverifyOnResume = true
	config.SetTimeout(60 * 60)
	config.GreaseEnabled = true
	config.GreaseSigAlgs = true
	configureCertificateCompression(config)
	return config
}

func newSSLClientSocket(clientContext *ClientContext, conn net.Conn, hostAndPort base.HostPortPair, config SocketConfig) *Conn {
	if clientContext == nil {
		panic("SSLClientSocketImpl: missing context")
	}
	c := &Conn{context: clientContext, hostAndPort: hostAndPort, sslConfig: config}
	c.changed.L = &c.mu
	c.bio = &socketBIOAdapter{Conn: conn, owner: c}
	return c
}

func (c *Conn) Connect(ctx context.Context, callback func(error)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if c.bio.Conn == nil {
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

	c.connecting = true
	c.tls.SetConnectState()
	c.nextHandshakeState = stateHandshake
	rv := c.doHandshakeLoop(nil)
	if rv != base.ERR_IO_PENDING {
		rv = c.finishHandshake(rv)
	}
	if rv == base.ERR_IO_PENDING && callback != nil {
		c.connectCallback = callback
		c.stopWatching = c.context.Runner.WatchCancellation(ctx, c.onConnectCanceled)
	}
	return rv
}

// GetECHRetryConfigs is only called on ERR_ECH_NOT_NEGOTIATED.
func (c *Conn) GetECHRetryConfigs() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte{}, c.tls.GetECHRetryConfigs()...)
}

func (c *Conn) disconnect() {
	c.closed = true
	c.cancelConnectCallback()
	if c.certVerifierRequest != nil {
		c.certVerifierRequest()
		c.certVerifierRequest = nil
	}
	c.bio.discardBuffers()
	if c.connecting {
		c.connectErr = net.ErrClosed
		c.connecting = false
	}
	c.alertPending = false
	c.cancelReadIfReady()
	if c.userRead.pending {
		c.userRead = socketOperation{err: net.ErrClosed}
	}
	// A previous peek or timed-out write may still own a TLS record.
	// The BIO's in-flight host buffer has a separate lifetime.
	var written int
	if c.tls != nil {
		written = c.tls.Abort()
	}
	if c.userWrite.pending {
		c.userWrite = socketOperation{n: written, err: net.ErrClosed}
	}
	c.changed.Broadcast()
}

func (c *Conn) IsConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.completedConnect || c.closed {
		return false
	}
	if c.userRead.pending || c.userWrite.pending {
		return true
	}
	return c.bio.isConnected()
}

func (c *Conn) IsConnectedAndIdle() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.completedConnect || c.closed {
		return false
	}
	// ReadIfReady retains only a callback, not a user buffer.
	if c.userRead.pending || c.userWrite.pending {
		return false
	}
	// Check unread ciphertext in the transport adapter. SSL_peek may
	// already hold plaintext and the BIO may still be flushing a write.
	if c.bio.hasPendingReadData() {
		return false
	}
	return c.bio.isConnectedAndIdle()
}

func (c *Conn) WasEverUsed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wasEverUsed
}

func (c *Conn) NegotiatedProtocol() string { return c.negotiatedProtocol }

func (c *Conn) PeerApplicationSettings() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.tls.HasApplicationSettings() {
		return nil
	}
	settings := c.tls.PeerApplicationSettings()
	if settings == nil {
		// Preserve an explicitly empty ALPS extension as a present value.
		return []byte{}
	}
	return settings
}

// getSSLInfo is called with the socket lock held.
func (c *Conn) getSSLInfo(info *Info) bool {
	*info = Info{}
	if !c.serverCertSeen {
		return false
	}
	cipher := c.tls.GetCurrentCipher()
	if cipher == nil {
		panic("SSLClientSocketImpl: missing current cipher")
	}
	ConnectionStatusSetCipherSuite(cipher.ProtocolID(), &info.ConnectionStatus)
	ConnectionStatusSetVersion(getNetSSLVersion(c.tls), &info.ConnectionStatus)
	return true
}

func (c *Conn) read(buf []byte) (int, error) {
	n, err := c.readIfReady(buf, nil)
	if bssl.WantsIO(err) {
		c.userRead = socketOperation{buf: buf, pending: true}
	}
	return n, err
}

// Read retains the buffer on ERR_IO_PENDING. ReadIfReady retains only
// the completion callback and leaves the caller free to reuse buf.
func (c *Conn) readIfReady(buf []byte, callback func(error)) (int, error) {
	n, err := c.doPayloadRead(buf)
	if bssl.WantsIO(err) {
		c.userReadCallback = callback
	} else if n > 0 {
		c.wasEverUsed = true
	}
	return n, err
}

// Other pending operations may still depend on the same BIO read.
func (c *Conn) cancelReadIfReady() {
	c.userReadCallback = nil
}

func (c *Conn) write(buf []byte, closeWrite bool) (int, error) {
	c.userWrite = socketOperation{buf: buf, closeWrite: closeWrite}
	n, err := c.doPayloadWrite()
	if bssl.WantsIO(err) {
		c.userWrite.pending = true
	} else {
		if err == nil && n > 0 {
			c.wasEverUsed = true
		}
		c.userWrite = socketOperation{}
	}
	return n, err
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
	c.tls = tls
	config.VerifyPeer = c.verifyCert
	tls.NewSession = c.newSessionCallback

	hostIsIPAddress := hostIsIPAddressNoBrackets(c.hostAndPort.Host)
	if !hostIsIPAddress && !tls.SetTLSExtHostName(c.hostAndPort.Host) {
		return nil, base.ERR_UNEXPECTED
	}

	if !config.SetGroupIDs(c.context.getSupportedGroups(false)) {
		return nil, base.ERR_UNEXPECTED
	}
	keyShares := c.context.getSupportedGroups(true)
	if len(keyShares) != 0 && !config.SetClientKeyShares(keyShares) {
		return nil, base.ERR_UNEXPECTED
	}

	if c.isCachingEnabled() {
		session, generation := c.context.cache.lookup(c.getSessionCacheKey(""))
		c.initialSessionCacheGenerationNumber = generation
		if session == nil {
			if peerAddress := peerIP(c.bio.Conn); peerAddress != "" {
				session, _ = c.context.cache.lookup(c.getSessionCacheKey(peerAddress))
			}
		}
		if session != nil {
			c.tls.SetSession(session)
		}
	}

	c.tls.SetBIO(ctx, c.bio)

	versionMin, versionMax := c.context.versionMin, c.context.versionMax
	if versionMin < bssl.TLS12 || versionMax < bssl.TLS12 {
		return nil, base.ERR_UNEXPECTED
	}
	if config.SetMinProtoVersion(versionMin) != nil || config.SetMaxProtoVersion(versionMax) != nil {
		return nil, base.ERR_UNEXPECTED
	}
	tls.LegacyServerConnect = true
	tls.EnableFalseStart = true
	if !config.SetStrictCipherList("ALL:!aPSK:!ECDSA+SHA1:!3DES") {
		return nil, base.ERR_UNEXPECTED
	}

	verifyPrefs := [...]uint16{
		bssl.SignMLDSA44, bssl.SignMLDSA65, bssl.SignMLDSA87,
		bssl.SignECDSAP256SHA256, bssl.SignRSAPSSRSAESHA256, bssl.SignRSAPKCS1SHA256,
		bssl.SignECDSAP384SHA384, bssl.SignRSAPSSRSAESHA384, bssl.SignRSAPKCS1SHA384,
		bssl.SignRSAPSSRSAESHA512, bssl.SignRSAPKCS1SHA512,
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
			if ok && !config.AddApplicationSettings(proto, settings) {
				return nil, base.ERR_UNEXPECTED
			}
		}
	}

	config.EnableSCT = true
	config.EnableOCSP = true
	c.tls.SetRenegotiateMode(bssl.RenegotiateExplicit)
	c.tls.SetShedHandshakeConfig(true)
	if err := c.configureEch(config); err != nil {
		return nil, err
	}
	config.PermuteExtensions = true
	if ids := c.sslConfig.TrustAnchorIDs; ids != nil && !config.SetRequestedTrustAnchors(ids) {
		return nil, base.ERR_UNEXPECTED
	}

	return config, nil
}

func (c *Conn) doReadCallback(n int, err error) func(error) {
	if n > 0 {
		c.wasEverUsed = true
	}
	if c.userRead.pending {
		c.userRead = socketOperation{n: n, err: err}
	}
	ready := c.userReadCallback
	c.userReadCallback = nil
	return ready
}

func (c *Conn) doWriteCallback(n int, err error) {
	if err == nil && n > 0 {
		c.wasEverUsed = true
	}
	c.userWrite = socketOperation{n: n, err: err}
}

func (c *Conn) doHandshake() error {
	err := c.tls.Handshake()
	if err == bssl.ErrWantX509Lookup {
		return ErrClientAuthCertNeeded
	}
	if err == bssl.ErrWantCertificateVerify {
		c.nextHandshakeState = stateHandshake
		return base.ERR_IO_PENDING
	}
	if bssl.WantsIO(err) {
		c.nextHandshakeState = stateHandshake
		return base.ERR_IO_PENDING
	}
	c.nextHandshakeState = stateHandshakeComplete
	return err
}

func (c *Conn) doHandshakeComplete(result error) error {
	if result != nil {
		return result
	}
	if proto := c.tls.NegotiatedProtocol(); len(proto) > 0 {
		c.negotiatedProtocol = nextProtoFromString(proto)
	}
	// CreateProxyParams calls ConfigureAlpn with renego_allowed=false for
	// every proxy protocol, including the no-ALPN fallback.
	c.tls.SetRenegotiateMode(bssl.RenegotiateNever)
	// GetSSLInfo requires the peer certificate and the current cipher.
	var info Info
	if !c.getSSLInfo(&info) {
		panic("SSLClientSocketImpl: incomplete session after handshake")
	}
	c.falseStart = c.tls.Version() < bssl.TLS13 && !c.tls.DidResume() && c.tls.InFalseStart()
	c.completedConnect = true
	c.nextHandshakeState = stateNone
	if !c.disablePostHandshakePeekForTesting {
		c.postTask(c.postHandshakePeek)
	}
	return nil
}

func (c *Conn) verifyCert(ctx context.Context, chain [][]byte, ocsp, scts []byte) error {
	if c.certVerifierRequest != nil {
		return c.handleVerifyResult()
	}
	if c.serverCertSeen {
		panic("SSLClientSocketImpl: duplicate server certificate")
	}
	peer := cert.CreateX509CertificateFromBuffers(chain)
	if peer == nil {
		return base.ERR_SSL_SERVER_CERT_BAD_FORMAT
	}
	if c.context.verifier == nil {
		return errors.New("naive: missing certificate verifier")
	}
	// A rejection authenticates only the retry configs, never a tunnel.
	hostname := c.hostAndPort.Host
	if override := c.tls.GetECHNameOverride(); override != "" {
		if hostIsIPAddressNoBrackets(override) {
			return base.ERR_ECH_FALLBACK_CERTIFICATE_INVALID
		}
		hostname = override
	}
	// Keep the presence bit for GetSSLInfo. The TLS session already owns
	// the DER chain, and callers do not request a second copy of its fields.
	c.serverCertSeen = true
	verifyCtx, cancel := context.WithCancel(ctx)
	c.certVerifierRequest = cancel
	_, c.certVerificationResult = c.context.verifier.Verify(verifyCtx, peer, hostname, ocsp, scts, c.context.certificateTime,
		func(_ cert.CertVerifyResult, err error) {
			c.dispatch(func() {
				c.mu.Lock()
				defer c.mu.Unlock()
				if !c.closed && verifyCtx.Err() == nil {
					c.onVerifyComplete(err)
				}
			})
		})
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
	c.certVerificationResult = nil
	c.certVerifierRequest()
	c.certVerifierRequest = nil
	var code base.NetError
	if errors.As(result, &code) && base.IsCertificateError(code) && c.tls.GetECHNameOverride() != "" {
		return base.ERR_ECH_FALLBACK_CERTIFICATE_INVALID
	}
	return result
}

func (c *Conn) doConnectCallback(rv error) {
	if callback := c.connectCallback; callback != nil {
		c.cancelConnectCallback()
		c.mu.Unlock()
		callback(rv)
		c.mu.Lock()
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
	if c.pendingReadErr != nil {
		rv := c.pendingReadErr
		c.pendingReadErr = nil
		return 0, rv
	}

	availableBuffer := buf
	var sslRet int
	var sslErr error
	for {
		sslRet, sslErr = c.tls.Read(availableBuffer)
		if sslRet > 0 {
			availableBuffer = availableBuffer[sslRet:]
		}
		// Renegotiation is disabled on a proxy connection.
		if len(availableBuffer) == 0 || sslRet <= 0 || !c.bio.hasPendingReadData() {
			break
		}
	}

	if sslRet <= 0 {
		if sslErr == bssl.ErrWantX509Lookup {
			c.pendingReadErr = ErrClientAuthCertNeeded
		} else {
			c.pendingReadErr = mapPayloadError(sslErr)
		}
		if sslErr == io.ErrUnexpectedEOF || errors.Is(c.pendingReadErr, base.ERR_CONNECTION_CLOSED) {
			c.pendingReadErr = io.EOF
		}
		if isTimeout(c.pendingReadErr) {
			c.bio.readErr = nil
		}
	}

	if len(availableBuffer) < len(buf) {
		rv := len(buf) - len(availableBuffer)
		if bssl.WantsIO(c.pendingReadErr) {
			c.pendingReadErr = nil
		}
		return rv, nil
	}
	rv := c.pendingReadErr
	c.pendingReadErr = nil
	return 0, rv
}

func (c *Conn) doPayloadWrite() (int, error) {
	if c.userWrite.closeWrite {
		return c.flushCloseWrite()
	}
	rv, sslErr := c.tls.Write(c.userWrite.buf)
	if sslErr == nil {
		if rv > len(c.userWrite.buf) {
			panic("SSLClientSocketImpl: excess bytes written")
		}
		return rv, nil
	}
	return rv, mapPayloadError(sslErr)
}

func (c *Conn) doPeek() {
	if !c.completedConnect {
		return
	}
	// TCP early data is disabled. SSL_peek completes a False Start
	// handshake before it leaves the first application byte buffered.
	if c.disablePostHandshakePeekForTesting || c.peekComplete {
		return
	}
	sslErr := c.tls.Peek()
	if sslErr != bssl.ErrWantRead && sslErr != bssl.ErrWantWrite {
		c.peekComplete = true
	}
}

func (c *Conn) retryAllOperations() {
	if c.closed {
		return
	}
	if c.nextHandshakeState == stateHandshake {
		c.onHandshakeIOComplete(nil)
	}
	if c.closed || c.connectErr != nil {
		return
	}

	c.doPeek()
	c.probeIdleTransport()

	rvRead, errRead := 0, error(bssl.ErrWantRead)
	rvWrite, errWrite := 0, error(bssl.ErrWantWrite)
	if c.userRead.pending {
		rvRead, errRead = c.doPayloadRead(c.userRead.buf)
	} else if c.userReadCallback != nil {
		errRead = nil
	}
	if c.userWrite.pending {
		rvWrite, errWrite = c.doPayloadWrite()
	}

	var ready func(error)
	var readDone, writeDone func(int, error)
	if !bssl.WantsIO(errRead) {
		readDone = c.userRead.complete
		ready = c.doReadCallback(rvRead, errRead)
	}
	if !bssl.WantsIO(errWrite) {
		writeDone = c.userWrite.complete
		c.doWriteCallback(rvWrite, errWrite)
	}
	c.changed.Broadcast()

	// SSLClientSocketImpl::RetryAllOperations delivers the read first.
	// Detach both results before the delegate can submit its next operation.
	if ready != nil || readDone != nil || writeDone != nil {
		c.mu.Unlock()
		if ready != nil {
			ready(errRead)
		}
		if readDone != nil {
			readDone(rvRead, errRead)
		}
		c.mu.Lock()
		if writeDone != nil && !c.closed {
			c.mu.Unlock()
			writeDone(rvWrite, errWrite)
			c.mu.Lock()
		}
	}
}

func (c *Conn) newSessionCallback(session *bssl.Session) {
	if !c.isCachingEnabled() {
		return
	}
	var ipAddr string
	if session.Get0Cipher().KeyExchangeNID() == bssl.NIDKXRSA {
		ipAddr = peerIP(c.bio.Conn)
		if ipAddr == "" {
			return
		}
	}

	c.context.cache.insert(c.initialSessionCacheGenerationNumber, c.getSessionCacheKey(ipAddr), session)
}

func (c *Conn) getSessionCacheKey(destIPAddress string) sessionKey {
	return sessionKey{
		server:                  c.hostAndPort,
		destIP:                  destIPAddress,
		networkAnonymizationKey: c.sslConfig.NetworkAnonymizationKey,
	}
}

func (c *Conn) isCachingEnabled() bool {
	return c.context.cache != nil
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
		if list := c.sslConfig.ECHConfigList; len(list) != 0 && !config.SetECHConfigList(list) {
			return base.ERR_INVALID_ECH_CONFIG_LIST
		}
	}
	return nil
}
