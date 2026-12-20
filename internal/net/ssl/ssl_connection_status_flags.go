// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/ssl/ssl_connection_status_flags.h in NaiveProxy v154.0.8037.49-5.

package ssl

const (
	sslConnectionCipherSuiteMask = 0xffff
	ConnectionVersionShift       = 20
	ConnectionVersionMask        = 7
)

type Version int

const (
	ConnectionVersionUnknown Version = iota
	ConnectionVersionSSL2
	ConnectionVersionSSL3
	ConnectionVersionTLS1
	ConnectionVersionTLS11
	ConnectionVersionTLS12
	ConnectionVersionTLS13
	ConnectionVersionQUIC
)

func ConnectionStatusToCipherSuite(status int) uint16 {
	return uint16(status)
}

func ConnectionStatusToVersion(status int) Version {
	return Version((status >> ConnectionVersionShift) & ConnectionVersionMask)
}

func ConnectionStatusSetCipherSuite(suite uint16, status *int) {
	*status &^= sslConnectionCipherSuiteMask
	*status |= int(suite)
}

func ConnectionStatusSetVersion(version Version, status *int) {
	*status &^= ConnectionVersionMask << ConnectionVersionShift
	*status |= (int(version) & ConnectionVersionMask) << ConnectionVersionShift
}
