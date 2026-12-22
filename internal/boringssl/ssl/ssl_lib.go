// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/ssl_lib.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"time"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

// The Go error owns the diagnostic that ERR_save_state would retain.
// A later read must restore it before consuming any more transport input.
func (c *Conn) setReadError(err error) {
	c.readShutdown = shutdownError
	c.readError = err
}

func (c *Conn) checkReadError() error {
	if c.readShutdown == shutdownError {
		return c.readError
	}
	return nil
}

func (c *Conn) canWrite() bool {
	return !c.InInit() || c.hs.canEarlyWrite
}

func (c *Conn) canRead() bool {
	// Only a server can read early data.
	return !c.InInit()
}

// Save record errors before the handshake adds operation-specific reasons.
// On retry the record method must neither consume input nor emit an alert.
func (c *Conn) sslOpenHandshake(outAlert *byte, in []byte) (consumed int, ret openRecordResult, err error) {
	if err := c.checkReadError(); err != nil {
		*outAlert = 0
		return 0, openRecordError, err
	}
	consumed, ret, err = c.openHandshake(outAlert, in)
	if ret == openRecordError {
		c.setReadError(err)
	}
	return consumed, ret, err
}

func (c *Conn) sslOpenChangeCipherSpec(outAlert *byte, in []byte) (consumed int, ret openRecordResult, err error) {
	if err := c.checkReadError(); err != nil {
		*outAlert = 0
		return 0, openRecordError, err
	}
	consumed, ret, err = c.openChangeCipherSpec(outAlert, in)
	if ret == openRecordError {
		c.setReadError(err)
	}
	return consumed, ret, err
}

func (c *Conn) sslOpenAppData(outAlert *byte, in []byte) (body []byte, consumed int, ret openRecordResult, err error) {
	if err := c.checkReadError(); err != nil {
		*outAlert = 0
		return nil, 0, openRecordError, err
	}
	body, consumed, ret, err = c.openAppData(outAlert, in)
	if ret == openRecordError {
		c.setReadError(err)
	}
	return body, consumed, ret, err
}

// ssl_ctx_get_current_time reads an optional timeval callback. The system
// clock uses _ftime on Windows and gettimeofday elsewhere.
func (ctx *Context) getCurrentTime() time.Time {
	var clock time.Time
	precision := time.Microsecond
	if ctx.Now != nil {
		clock = ctx.Now()
	} else {
		clock = time.Now()
		if runtime.GOOS == "windows" {
			precision = time.Millisecond
		}
	}
	if clock.Unix() < 0 {
		return time.Unix(0, 0)
	}
	return clock.Truncate(precision)
}

func (c *Conn) canRenegotiate() bool {
	if c.version != 0 && c.version >= TLS13 {
		return false
	}
	if c.config == nil {
		return false
	}
	return c.renegotiateMode == RenegotiateExplicit
}

func (c *Conn) maybeShedHandshakeConfig() {
	if c.hs != nil || c.config == nil || !c.config.shedHandshakeConfig || c.canRenegotiate() {
		return
	}
	c.config = nil
}

// NewContext creates the SSL_CTX defaults for TLS_with_buffers_method.
// Connections inherit these settings before their own setters run.
func NewContext(noAESHardware bool) (*Context, error) {
	cfg := &Context{
		Config:               Config{NoAESHardware: noAESHardware},
		sessionPSKDHETimeout: defaultSessionPSKDHETimeout,
		options:              SSL_OP_ALL,
		mode:                 SSL_MODE_NO_AUTO_CHAIN,
	}
	cfg.SetTimeout(0)
	if !cfg.SetStrictCipherList(defaultCipherList) ||
		!createDefaultTLS13CipherList(&cfg.tls13CipherList, !cfg.NoAESHardware) ||
		setMaxVersion(&cfg.MaxVersion, 0) != nil ||
		setMinVersion(&cfg.MinVersion, 0) != nil {
		return nil, ERR_R_INTERNAL_ERROR
	}
	cfg.Groups = DefaultSupportedGroupIDs()
	return cfg, nil
}

// SSLImpl::SSLImpl inherits the per-connection modes from SSL_CTX.
func newSSLImpl(ctx *Context) *Conn {
	return &Conn{
		ctx:             ctx,
		options:         ctx.options,
		mode:            ctx.mode,
		EnableEarlyData: ctx.EnableEarlyData,
	}
}

// NewSSL initializes the connection from SSL_CTX. The second result is the
// SSL_CONFIG for use by the caller's setters before the first handshake.
func NewSSL(ctx *Context) (*Conn, *Config, error) {
	if ctx == nil {
		return nil, nil, SSL_R_NULL_SSL_CTX
	}
	ssl := newSSLImpl(ctx)
	config := &Config{UseNewALPSCodepoint: true}
	ssl.config = config
	config.MinVersion = ctx.MinVersion
	config.MaxVersion = ctx.MaxVersion
	config.CertCallback = ctx.CertCallback
	config.CustomVerifyCallback = ctx.CustomVerifyCallback
	config.PermuteExtensions = ctx.PermuteExtensions
	config.NoAESHardware = ctx.NoAESHardware
	if !config.tls13CipherList.copyFrom(&ctx.tls13CipherList) {
		return nil, nil, ERR_R_INTERNAL_ERROR
	}
	config.Groups = append([]uint16(nil), ctx.Groups...)
	config.alpnClientProtoList = bytes.Clone(ctx.alpnClientProtoList)
	config.VerifySigAlgs = append([]uint16(nil), ctx.VerifySigAlgs...)
	if ctx.RequestedTrustAnchors != nil {
		config.RequestedTrustAnchors = bytes.Clone(ctx.RequestedTrustAnchors)
	}
	config.EnableSCT = ctx.EnableSCT
	config.EnableOCSP = ctx.EnableOCSP
	ssl.quicMethod = ctx.quicMethod
	if err := tlsNew(ssl); err != nil {
		return nil, nil, err
	}
	return ssl, config, nil
}

// SetConnectState selects ssl_client_handshake on this client-only SSL.
// Re-selecting the role preserves any handshake already in progress.
func (c *Conn) SetConnectState() {
	c.handshakeFunc = (*handshake).clientHandshake
}

// QUICMaxHandshakeFlightLen returns SSL_quic_max_handshake_flight_len for a
// client configured with the proxy's certificate list limit.
func QUICMaxHandshakeFlightLen(level EncryptionLevel) int {
	const defaultLimit = 16384
	switch level {
	case EncryptionInitial:
		return defaultLimit
	case EncryptionEarlyData:
		return 0
	case EncryptionHandshake:
		if 2*MaxCertList > defaultLimit {
			return 2 * MaxCertList
		}
		return defaultLimit
	case EncryptionApplication:
		return defaultLimit
	}
	return 0
}

func (q *Conn) ReadLevel() EncryptionLevel  { return q.quicReadLevel }
func (q *Conn) WriteLevel() EncryptionLevel { return q.quicWriteLevel }

// ProvideQUICData appends bytes at the current read level without driving
// the handshake. The QUIC transport owns errors from this call.
func (q *Conn) ProvideQUICData(level EncryptionLevel, data []byte) error {
	if q.closed {
		return net.ErrClosed
	}
	if !q.isQUIC() {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	if level != q.quicReadLevel {
		return SSL_R_WRONG_ENCRYPTION_LEVEL_RECEIVED
	}
	newLen := len(q.hsBuf) + len(data)
	if newLen < len(data) || newLen > QUICMaxHandshakeFlightLen(level) {
		return SSL_R_EXCESSIVE_MESSAGE_SIZE
	}
	if !q.appendHandshakeData(data) {
		return ERR_R_INTERNAL_ERROR
	}
	return nil
}

func (c *Conn) doHandshake() error {
	if c.handshakeFunc == nil {
		return SSL_R_CONNECTION_TYPE_NOT_SET
	}
	if !c.InInit() {
		return nil
	}
	earlyReturn, err := c.hs.runHandshake()
	if err != nil {
		return err
	}
	if !earlyReturn {
		c.hs = nil
		c.maybeShedHandshakeConfig()
	}
	return nil
}

func (c *Conn) doPostHandshake(msg message) error {
	if c.version >= TLS13 {
		return c.tls13PostHandshake(msg)
	}
	if msg.typ != mtHelloRequest || msg.body.Len() != 0 {
		return c.sendFatal(SSL_AD_DECODE_ERROR, SSL_R_BAD_HELLO_REQUEST)
	}
	c.renegotiatePending = true
	if c.renegotiateMode == RenegotiateExplicit {
		return nil
	}
	// The other proxy mode is ssl_renegotiate_never. SSL_renegotiate
	// rejects it at the ssl_can_renegotiate check.
	return c.sendFatal(SSL_AD_NO_RENEGOTIATION, SSL_R_NO_RENEGOTIATION)
}

// ProcessQUICPostHandshake processes complete post-handshake messages
// already buffered by ProvideQUICData.
func (q *Conn) ProcessQUICPostHandshake() error {
	if q.closed {
		return net.ErrClosed
	}
	if !q.isQUIC() || q.InInit() {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	if err := q.checkReadError(); err != nil {
		return err
	}
	for {
		msg, ok := q.getMessage()
		if !ok {
			return nil
		}
		if err := q.doPostHandshake(msg); err != nil {
			q.setReadError(err)
			return err
		}
		q.nextMessage()
	}
}

func (c *Conn) readImpl() error {
	if c.handshakeFunc == nil {
		return SSL_R_UNINITIALIZED
	}
	if err := c.checkReadError(); err != nil {
		return err
	}
	for len(c.pendingAppData) == 0 {
		if c.renegotiatePending {
			return ErrWantRenegotiate
		}
		for !c.canRead() {
			if err := c.Handshake(); err != nil {
				// Only close_notify returns zero from SSL_do_handshake.
				if a, ok := err.(*AlertError); ok && a.Remote && a.Alert == SSL_AD_CLOSE_NOTIFY && a.Err == io.ErrUnexpectedEOF {
					return SSL_R_SSL_HANDSHAKE_FAILURE
				}
				return err
			}
		}
		if msg, ok := c.getMessage(); ok {
			if err := c.doPostHandshake(msg); err != nil {
				c.setReadError(err)
				return err
			}
			c.nextMessage()
			continue
		}
		alert := SSL_AD_DECODE_ERROR
		body, consumed, ret, err := c.sslOpenAppData(&alert, c.readBuffer.data)
		retry, err := c.handleOpenRecord(ret, consumed, alert, err)
		if err != nil {
			return err
		}
		if !retry {
			c.pendingAppData = body
			c.keyUpdateCount = 0
		}
	}
	return nil
}

// Read consumes only the plaintext returned by Peek.
func (c *Conn) Read(buf []byte) (int, error) {
	n, err := c.Peek(buf)
	if n <= 0 {
		return n, err
	}
	c.pendingAppData = c.pendingAppData[n:]
	if len(c.pendingAppData) == 0 {
		c.pendingAppData = nil
		c.readBuffer.discardConsumed()
	}
	return n, nil
}

// Peek drives the handshake and record layer even for an empty destination.
// The plaintext remains available to the next Read.
func (c *Conn) Peek(buf []byte) (int, error) {
	if c.isQUIC() {
		return 0, ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	if err := c.readImpl(); err != nil {
		c.handleReadError(err)
		return 0, err
	}
	return copy(buf, c.pendingAppData), nil
}

// Write on a non-blocking BIO may return ErrWantWrite. The caller must
// retry with the original buffer or abandon the socket with Abort.
func (c *Conn) Write(p []byte) (int, error) {
	if c.isQUIC() {
		return 0, ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	if c.handshakeFunc == nil {
		return 0, SSL_R_UNINITIALIZED
	}
	var needsHandshake bool
	for {
		if !c.canWrite() {
			if err := c.Handshake(); err != nil {
				if a, ok := err.(*AlertError); ok && a.Remote && a.Alert == SSL_AD_CLOSE_NOTIFY && a.Err == io.ErrUnexpectedEOF {
					return 0, SSL_R_SSL_HANDSHAKE_FAILURE
				}
				return 0, err
			}
		}
		n, err := c.tlsWriteAppData(&needsHandshake, p)
		if !needsHandshake {
			return n, err
		}
	}
}

// SSL_shutdown performs one step per call. A successful send can
// complete both directions if SSL_read already received close_notify.
func (c *Conn) shutdown() (bool, error) {
	if c.handshakeFunc == nil {
		return false, SSL_R_UNINITIALIZED
	}
	if c.InInit() {
		return true, nil
	}
	if c.writeShutdown != shutdownCloseNotify {
		if err := c.sendAlertImpl(alertWarning, SSL_AD_CLOSE_NOTIFY); err != nil {
			return false, err
		}
	} else if c.alertDispatch {
		if err := c.dispatchAlert(); err != nil {
			return false, err
		}
	} else if c.readShutdown != shutdownCloseNotify {
		if err := c.readImpl(); err == nil {
			return false, SSL_R_APPLICATION_DATA_ON_SHUTDOWN
		} else if c.readShutdown != shutdownCloseNotify {
			return false, err
		}
	}
	return c.readShutdown == shutdownCloseNotify, nil
}

func (cfg *Config) SetQUICTransportParams(params []byte) bool {
	if cfg == nil {
		return false
	}
	cfg.quicTransportParams = bytes.Clone(params)
	return true
}

func (q *Conn) PeerTransportParameters() []byte { return bytes.Clone(q.peerQUICTransportParams) }

func (c *Conn) InEarlyData() bool {
	if c.hs == nil {
		return false
	}
	return c.hs.inEarlyData
}

func (c *Conn) EarlyDataAccepted() bool { return c.earlyDataAccepted }

func (c *Conn) ResetEarlyDataReject() {
	h := c.hs
	if h == nil || h.wait != hsEarlyDataRejected {
		panic("TLS: unexpected early data reset")
	}
	h.wait = hsOK
	h.inEarlyData = false
	h.earlySession = nil
	c.pendingWrite = nil
	c.unreportedBytesWritten = 0
}

func (code sslError) Error() string {
	switch code {
	case ErrWantRead:
		return "WANT_READ"
	case ErrWantWrite:
		return "WANT_WRITE"
	case ErrWantX509Lookup:
		return "WANT_X509_LOOKUP"
	case ErrEarlyDataRejected:
		return "EARLY_DATA_REJECTED"
	case ErrWantCertificateVerify:
		return "WANT_CERTIFICATE_VERIFY"
	case ErrWantRenegotiate:
		return "WANT_RENEGOTIATE"
	default:
		return ""
	}
}

func (c *Conn) SetOptions(options uint32) uint32 {
	c.options |= options
	return c.options
}

func (c *Conn) ClearOptions(options uint32) uint32 {
	c.options &^= options
	return c.options
}

func (c *Conn) GetOptions() uint32   { return c.options }
func (ctx *Context) GetMode() uint32 { return ctx.mode }

func (c *Conn) SetMode(mode uint32) uint32 {
	c.mode |= mode
	return c.mode
}

func (c *Conn) ClearMode(mode uint32) uint32 {
	c.mode &^= mode
	return c.mode
}

func (c *Conn) GetMode() uint32 { return c.mode }

func checkNoDuplicates(list []uint16) error {
	if len(list) < 2 {
		return nil
	}
	for i := 0; i < len(list)-1; i++ {
		for j := i + 1; j < len(list); j++ {
			if list[i] == list[j] {
				return SSL_R_DUPLICATE_GROUP
			}
		}
	}
	return nil
}

func checkGroupIDs(ids []uint16) error {
	for _, id := range ids {
		if !isKnownGroupID(id) {
			return SSL_R_UNSUPPORTED_ELLIPTIC_CURVE
		}
	}
	return checkNoDuplicates(ids)
}

func validateKeyShares(requested, groups []uint16) error {
	if err := checkNoDuplicates(requested); err != nil {
		return err
	}
	if len(requested) > len(groups) {
		return errors.New("TLS: too many key shares")
	}
	keySharesIdx, groupsIdx := 0, 0
	for keySharesIdx < len(requested) && groupsIdx < len(groups) {
		if requested[keySharesIdx] == groups[groupsIdx] {
			keySharesIdx++
		}
		groupsIdx++
	}
	if keySharesIdx != len(requested) {
		return errors.New("TLS: key shares are not an ordered subsequence of groups")
	}
	return nil
}

func (cfg *Config) clearKeySharesIfInvalid() {
	if cfg.KeyShares == nil {
		return
	}
	if validateKeyShares(cfg.KeyShares, cfg.Groups) != nil {
		cfg.KeyShares = nil
	}
}

// This client always supplies a null group-flags argument.
func (cfg *Config) setGroupIDsAndFlags(ids []uint16) error {
	if len(ids) == 0 {
		ids = DefaultSupportedGroupIDs()
	}
	if err := checkGroupIDs(ids); err != nil {
		return err
	}
	cfg.Groups = append([]uint16(nil), ids...)
	return nil
}

func (cfg *Config) SetGroupIDs(ids []uint16) error {
	if cfg == nil {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	if err := cfg.setGroupIDsAndFlags(ids); err != nil {
		return err
	}
	cfg.clearKeySharesIfInvalid()
	return nil
}

func (c *Conn) GroupID() uint16 {
	session := c.GetSession()
	if session == nil {
		return 0
	}
	return session.groupID
}

func (cfg *Config) SetClientKeyShares(ids []uint16) error {
	if cfg == nil {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	if err := validateKeyShares(ids, cfg.Groups); err != nil {
		return err
	}
	// A present, empty selection suppresses the default key shares.
	cfg.KeyShares = append([]uint16{}, ids...)
	return nil
}

// SSL_get_ciphers consults SSL_CTX for TLS 1.2 until the caller installs
// a connection-specific list. An explicitly empty list still overrides it.
func (c *Conn) getCiphers() *cipherPreferenceList {
	if c == nil || c.config == nil {
		return nil
	}
	if c.config.cipherList.ciphers != nil {
		return &c.config.cipherList
	}
	return &c.ctx.cipherList
}

func (cfg *Config) SetStrictCipherList(rule string) bool {
	if cfg == nil {
		return false
	}
	return createCipherList(&cfg.cipherList, rule, !cfg.NoAESHardware, true) == nil
}

// ServerName returns the client SNI for TLSEXT_NAMETYPE_host_name.
func (c *Conn) ServerName() string { return c.hostname }

// Get0SignedCertTimestampList borrows the current peer session's SCT list.
func (c *Conn) Get0SignedCertTimestampList() []byte {
	session := c.GetSession()
	if session == nil {
		return nil
	}
	return session.signedCertTimestampList
}

// Get0OCSPResponse borrows the current peer session's stapled response.
func (c *Conn) Get0OCSPResponse() []byte {
	session := c.GetSession()
	if session == nil {
		return nil
	}
	return session.ocspResponse
}

// SetTLSExtHostName accepts the non-null argument to SSL_set_tlsext_host_name.
// A Go string may contain an embedded NUL, which cannot be part of the name.
func (c *Conn) SetTLSExtHostName(name string) error {
	c.hostname = ""
	if len(name) == 0 || len(name) > 255 || strings.IndexByte(name, 0) >= 0 {
		return SSL_R_SSL3_EXT_INVALID_SERVERNAME
	}
	c.hostname = name
	return nil
}

// SetALPNProtos returns nil for SSL_set_alpn_protos' zero success result.
func (config *Config) SetALPNProtos(protos []byte) error {
	if config == nil {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	if len(protos) != 0 && !isValidALPNList(protos) {
		return SSL_R_INVALID_ALPN_PROTOCOL_LIST
	}
	config.alpnClientProtoList = bytes.Clone(protos)
	return nil
}

func (c *Conn) NegotiatedProtocol() string {
	if c.InEarlyData() {
		return c.hs.earlySession.earlyALPN
	}
	return c.alpnSelected
}

// AddApplicationSettings appends one SSL_add_application_settings registration.
// The extension and the lookup both follow registration order.
func (config *Config) AddApplicationSettings(protocol string, settings []byte) bool {
	if config == nil {
		return false
	}
	config.alpsConfigs = append(config.alpsConfigs, alpsConfig{protocol, bytes.Clone(settings)})
	return true
}

func (c *Conn) PeerApplicationSettings() []byte {
	session := c.GetSession()
	if session == nil {
		return nil
	}
	return bytes.Clone(session.peerApplicationSettings)
}

func (c *Conn) HasApplicationSettings() bool {
	session := c.GetSession()
	return session != nil && session.hasApplicationSettings
}

// AddCertCompressionAlg registers a unique certificate compression algorithm.
func (cfg *Context) AddCertCompressionAlg(alg CertCompression) bool {
	for _, registered := range cfg.CertCompression {
		if registered.ID == alg.ID {
			return false
		}
	}
	cfg.CertCompression = append(cfg.CertCompression, alg)
	return true
}

func (c *Conn) GetCurrentCipher() *Cipher {
	session := c.GetSession()
	if session == nil {
		return nil
	}
	return session.cipher
}

func (c *Conn) DidResume() bool { return c.sessionReused || c.InEarlyData() }

// SetQUICMethod selects the method copied to each SSL created by NewSSL.
// This client only implements TLS_with_buffers_method, never DTLS.
func (ctx *Context) SetQUICMethod(method QUICMethod) bool {
	ctx.quicMethod = method
	return true
}

func (c *Conn) SetQUICMethod(method QUICMethod) bool {
	c.quicMethod = method
	return true
}

// Each SSL has one ex_data user, either SSLClientSocketImpl or TlsConnection.
// Their callbacks use the same slot because the two contexts are disjoint.
func (c *Conn) SetExData(data any) { c.exData = data }

func (c *Conn) GetExData() any          { return c.exData }
func (c *Conn) HandshakeComplete() bool { return !c.InInit() }

func (c *Conn) InInit() bool {
	return c.hs != nil && !c.hs.handshakeFinalized
}

func (c *Conn) InFalseStart() bool {
	if c.hs == nil {
		return false
	}
	return c.hs.inFalseStart
}

func (c *Conn) isQUIC() bool { return c.quicMethod != nil }

func (c *Conn) SetRenegotiateMode(mode RenegotiateMode) {
	c.renegotiateMode = mode
	c.maybeShedHandshakeConfig()
}

func (c *Conn) PeerSignatureAlgorithm() uint16 {
	session := c.GetSession()
	if session == nil {
		return 0
	}
	return session.peerSignatureAlgorithm
}

func (c *Conn) SetShedHandshakeConfig(enable bool) {
	if c.config == nil {
		return
	}
	c.config.shedHandshakeConfig = enable
}

func (c *Conn) SetQUICUseLegacyCodepoint(useLegacy bool) {
	if c.config == nil {
		return
	}
	c.config.quicUseLegacyCodepoint = useLegacy
}

func (c *Conn) CurveID() uint16 { return c.GroupID() }

// The match is available only until SSL_do_handshake releases the handshake.
func (c *Conn) PeerMatchedTrustAnchor() bool {
	return c.hs != nil && c.hs.peerMatchedTrustAnchor
}

func (config *Config) SetRequestedTrustAnchors(ids []byte) error {
	if config == nil {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	var anchors bs.CBS
	anchors.Init(ids)
	if !isValidTrustAnchorList(anchors) {
		return SSL_R_INVALID_TRUST_ANCHOR_LIST
	}
	// Calling the setter requests the extension, even for an empty list.
	config.RequestedTrustAnchors = append([]byte{}, ids...)
	return nil
}

func (cfg *Config) SetServerPaddingRequest(numBytes uint16) {
	if cfg == nil {
		return
	}
	cfg.serverPaddingRequest = &numBytes
}

func (c *Conn) ServerSentRequestedPadding() bool {
	return c.serverSentRequestedPadding
}
