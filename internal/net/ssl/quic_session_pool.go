// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_session_pool.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"

// QUICCryptoConfig holds the verifier, session cache and SSL_CTX of
// one QuicCryptoClientConfig. The session pool owns its lifetime.
type QUICCryptoConfig struct {
	client *ClientContext
	proof  *proofVerifierChromium
	config qcrypto.ClientConfig
}

// NewQUICCryptoConfig takes ownership of a fresh set of hostnames. It
// never shares the caller's origin map or another partition's verifier.
func (c *ClientContext) NewQUICCryptoConfig(allowedHosts map[string]struct{}) *QUICCryptoConfig {
	owner := &QUICCryptoConfig{
		client: c,
		proof:  newProofVerifierChromium(c.verifier, allowedHosts, c.certificateTime),
		config: qcrypto.ClientConfig{
			SessionCache: new(qcrypto.ClientSessionCache),
			TLS:          createClientSSLCtx(!defaultAESHardware()),
		},
	}
	config := &owner.config
	config.PreferredGroups = c.getSupportedGroups(false)
	if shares := c.getSupportedGroups(true); len(shares) != 0 {
		config.ClientKeyShares = shares
	}

	config.ALPSUseNewCodepoint = true
	configureQuicCryptoClientConfig(config)
	return owner
}

// net/quic/quic_context.cc. The client has no SSL key logger.
func configureQuicCryptoClientConfig(config *qcrypto.ClientConfig) {
	if config.TLS != nil {
		configureCertificateCompression(config.TLS)
	}
}

// ForServer binds a single TLS handshaker to its server ID.
func (o *QUICCryptoConfig) ForServer(serverName string, port int) *qcrypto.ClientConfig {
	return o.ForEndpoint(serverName, port, nil)
}

// ForEndpoint also supplies the metadata from this session's resolution.
func (o *QUICCryptoConfig) ForEndpoint(serverName string, port int, echConfigList []byte) *qcrypto.ClientConfig {
	if o.config.TLS == nil {
		return nil
	}
	// Share the SSL_CTX and ticket cache within this partition. Each handshake
	// gets private group preferences and applies them to its own SSL.
	config := o.config
	config.PreferredGroups = append([]uint16(nil), config.PreferredGroups...)
	config.ClientKeyShares = append([]uint16(nil), config.ClientKeyShares...)
	config.ServerID = qcrypto.NewServerID(serverName, uint16(port))
	config.SSLConfig = o.client.getQUICSSLConfig(o.client.getEchMode(serverName), echConfigList)
	config.VerifyPeerAsync = o.proof.bindVerifyCertChain(serverName)
	return &config
}
