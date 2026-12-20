// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_response_info.h in NaiveProxy v154.0.8037.49-5.

package http

import "github.com/metacubex/naiveproxy-go/internal/net/base"

// HttpResponseInfo belongs to the proxy socket. The parser borrows it
// until the final response. Delegates receive only the header block.
type responseInfo struct {
	wasFetchedViaSpdy bool
	connectionInfo    connectionInfo
	authChallenge     *base.AuthChallengeInfo
	headers           *ResponseHeaders
}
