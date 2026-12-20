// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/net_errors.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package base defines Chromium network addresses, proxy parameters and errors.
package base

type NetError int

const OK NetError = 0

func (n NetError) Error() string {
	return "net::" + errorToShortString(n)
}

func errorToShortString(err NetError) string {
	if err == OK {
		return "OK"
	}
	errorString := netErrorLabel(err)
	return "ERR_" + errorString
}

func (n NetError) Timeout() bool   { return n == ERR_TIMED_OUT || n == ERR_CONNECTION_TIMED_OUT }
func (n NetError) Temporary() bool { return n.Timeout() }

func IsCertificateError(e NetError) bool {
	const ERR_CERT_BEGIN = ERR_CERT_COMMON_NAME_INVALID
	return e <= ERR_CERT_BEGIN && e > ERR_CERT_END || e == ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN
}
