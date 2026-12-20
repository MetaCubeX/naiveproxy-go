// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/ssl/ssl_info.h in NaiveProxy v154.0.8037.49-5.

package ssl

// The outbound only consumes connection_status from SSLInfo.
type Info struct {
	ConnectionStatus int
}
