// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_connection_info.h in NaiveProxy v154.0.8037.49-5.

package http

// Preserve the numeric values of the connection types assigned while
// parsing a CONNECT response. Other protocol versions don't use this parser.
type connectionInfo uint8

const (
	connectionUnknown connectionInfo = 0
	connectionHTTP11  connectionInfo = 1
	connectionHTTP09  connectionInfo = 8
	connectionHTTP10  connectionInfo = 9
)
