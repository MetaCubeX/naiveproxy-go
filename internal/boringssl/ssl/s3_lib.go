// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/s3_lib.cc in NaiveProxy v154.0.8037.49-5.

package ssl

// tls_new installs both null ciphers and the initial handshake as a unit.
func tlsNew(c *connection) error {
	var readAEAD, writeAEAD aeadContext
	hs, err := newHandshake(c)
	if err != nil {
		return err
	}
	c.ssl3State = ssl3State{readAEAD: readAEAD, writeAEAD: writeAEAD, hs: hs}
	return nil
}
