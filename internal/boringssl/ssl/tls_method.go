// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/tls_method.cc in NaiveProxy v154.0.8037.49-5.

package ssl

// A rejected secret fails the state transition without adding a reason to
// the error queue. The Go handshake must still return a non-nil error.
const errNoReason Reason = 0

func (c *Conn) onHandshakeComplete() {
	if len(c.hsBuf) == 0 {
		c.hsBuf = nil
	}
}

func (c *Conn) setReadState(level EncryptionLevel, aead aeadContext, secret []byte) error {
	if c.hasUnprocessedHandshakeData() {
		return c.sendFatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_EXCESS_HANDSHAKE_DATA)
	}
	if c.isQUIC() {
		if !c.quicMethod.SetReadSecret(c, level, aead.cipher, secret) {
			return errNoReason
		}
		if level == EncryptionEarlyData {
			return nil
		}
		c.quicReadLevel = level
	}
	c.readSequence = 0
	c.aeadReadCtx = aead
	return nil
}

func (c *Conn) setWriteState(level EncryptionLevel, aead aeadContext, secret []byte) error {
	if err := c.flushPendingHSData(); err != nil {
		return err
	}
	if c.isQUIC() {
		if !c.quicMethod.SetWriteSecret(c, level, aead.cipher, secret) {
			return errNoReason
		}
		if level == EncryptionEarlyData {
			return nil
		}
		c.quicWriteLevel = level
	}
	c.writeSequence = 0
	c.aeadWriteCtx = aead
	return nil
}
