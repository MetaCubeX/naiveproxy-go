// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/tls_method.cc in NaiveProxy v154.0.8037.49-5.

package ssl

func (c *connection) onHandshakeComplete() {
	if len(c.hsBuf) == 0 {
		c.hsBuf = nil
	}
}

func (c *connection) setReadState(level EncryptionLevel, aead aeadContext, secret []byte) error {
	if c.hasUnprocessedHandshakeData() {
		return c.sendFatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_EXCESS_HANDSHAKE_DATA)
	}
	if c.isQUIC() {
		if err := c.quic.SetReadSecret(level, aead.suite.id, secret); err != nil {
			return err
		}
		if level == EncryptionEarlyData {
			return nil
		}
		c.readLevel = level
	}
	c.readSeq = 0
	c.readAEAD = aead
	return nil
}

func (c *connection) setWriteState(level EncryptionLevel, aead aeadContext, secret []byte) error {
	if err := c.flushPendingHSData(); err != nil {
		return err
	}
	if c.isQUIC() {
		if err := c.quic.SetWriteSecret(level, aead.suite.id, secret); err != nil {
			return err
		}
		if level == EncryptionEarlyData {
			return nil
		}
		c.writeLevel = level
	}
	c.writeSeq = 0
	c.writeAEAD = aead
	return nil
}
