// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_request_info.h in NaiveProxy v154.0.8037.49-5.

package http

import "github.com/metacubex/naiveproxy-go/internal/url"

// HttpRequestInfo fields passed to CreateSpdyHeadersFromHttpRequest.
type requestInfo struct {
	url          url.GURL
	method       string
	extraHeaders RequestHeaders
}
