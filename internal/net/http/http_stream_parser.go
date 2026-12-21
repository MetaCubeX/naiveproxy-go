// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_stream_parser.cc (CONNECT request and response headers) in NaiveProxy v154.0.8037.49-5.

package http

import (
	"io"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

const (
	headerBufInitialSize = 4 * 1024
	maxHeaderBufSize     = headerBufInitialSize * 64
)

type parserState uint8

const (
	parserNone parserState = iota
	parserSendHeaders
	parserSendHeadersComplete
	// CONNECT has no upload stream.
	_ // STATE_SEND_BODY
	_ // STATE_SEND_BODY_COMPLETE
	_ // STATE_SEND_REQUEST_READ_BODY_COMPLETE
	parserSendRequestComplete
	parserReadHeaders
	parserReadHeadersComplete
	_ // STATE_READ_BODY
	_ // STATE_READ_BODY_COMPLETE
	parserDone
)

// HttpProxyClientSocket uses a synthetic HTTPS URL for the CONNECT target,
// including for a plaintext proxy. A 407 has no body consumer because both
// Naive socket requests supply a null ProxyAuthCallback.
type streamParser struct {
	ioState                   parserState
	url                       url.GURL
	method                    string
	requestHeaders            *base.DrainableIOBuffer
	readBuf                   *base.GrowableIOBuffer
	readBufUnusedOffset       int
	responseHeaderStartOffset int
	response                  *responseInfo
	responseBodyLength        int64
	responseIsKeepAlive       bool
	hasSeenStatusLine         bool
	streamSocket              base.AsyncStream
	ioCallback                func(int, error)
	callback                  func(error)
	connectionIsReused        bool
	pendingReadErr            error
}

func newStreamParser(streamSocket base.AsyncStream, connectionIsReused bool, requestURL url.GURL, method string, readBuffer *base.GrowableIOBuffer) *streamParser {
	p := &streamParser{
		url:                       requestURL,
		method:                    method,
		readBuf:                   readBuffer,
		responseHeaderStartOffset: -1,
		responseBodyLength:        -1,
		streamSocket:              streamSocket,
		connectionIsReused:        connectionIsReused,
	}
	p.ioCallback = p.onIOComplete
	return p
}

func (p *streamParser) sendRequest(requestLine string, headers RequestHeaders, response *responseInfo, callback func(error)) error {
	p.response = response
	// The supplied stream is connected. RemoteAddr has no error return
	// and the proxy does not inspect HttpResponseInfo::remote_endpoint.
	request := requestLine + headers.ToString()
	p.ioState = parserSendHeaders
	// No upload data can be merged with CONNECT.
	headersIOBuf := base.NewDrainableIOBuffer([]byte(request))
	p.requestHeaders = &headersIOBuf
	rv := p.doLoop(0, nil)
	if rv == base.ERR_IO_PENDING {
		p.callback = callback
	}
	return rv
}

func (p *streamParser) readResponseHeaders(callback func(error)) error {
	if p.ioState == parserDone {
		return base.ERR_CONNECTION_CLOSED
	}
	result := 0
	p.ioState = parserReadHeaders
	if p.readBuf.Offset() > 0 {
		result = p.readBuf.Offset()
		p.readBuf.SetOffset(0)
	}
	if result > 0 {
		p.ioState = parserReadHeadersComplete
	}
	rv := p.doLoop(result, nil)
	if rv == base.ERR_IO_PENDING {
		p.callback = callback
	}
	return rv
}

func (p *streamParser) onIOComplete(result int, err error) {
	// A partial host write may complete after its CONNECT was canceled.
	if p.callback == nil {
		return
	}
	if rv := p.doLoop(result, err); rv != base.ERR_IO_PENDING {
		callback := p.callback
		p.callback = nil
		callback(rv)
	}
}

func (p *streamParser) doLoop(result int, err error) error {
	for {
		state := p.ioState
		p.ioState = parserNone
		switch state {
		case parserSendHeaders:
			result, err = p.doSendHeaders()
		case parserSendHeadersComplete:
			err = p.doSendHeadersComplete(result, err)
		case parserSendRequestComplete:
			err = p.doSendRequestComplete(err)
		case parserReadHeaders:
			result, err = p.doReadHeaders()
		case parserReadHeadersComplete:
			err = p.doReadHeadersComplete(result, err)
		default:
			return base.ERR_FAILED
		}
		if err == base.ERR_IO_PENDING || p.ioState == parserDone || p.ioState == parserNone {
			return err
		}
	}
}

func (p *streamParser) doSendHeaders() (int, error) {
	bytesRemaining := p.requestHeaders.BytesRemaining()
	p.ioState = parserSendHeadersComplete
	buf := p.requestHeaders.Data()[:bytesRemaining]
	return p.streamSocket.WriteAsync(buf, p.ioCallback)
}

func (p *streamParser) doSendHeadersComplete(result int, err error) error {
	if err == nil && (result <= 0 || result > p.requestHeaders.BytesRemaining()) {
		err = io.ErrShortWrite
	}
	if err != nil {
		p.ioState = parserSendRequestComplete
		return err
	}
	p.requestHeaders.DidConsume(result)
	if p.requestHeaders.BytesRemaining() > 0 {
		p.ioState = parserSendHeaders
		return nil
	}
	p.ioState = parserSendRequestComplete
	return nil
}

func (p *streamParser) doSendRequestComplete(result error) error {
	p.requestHeaders = nil
	return result
}

func (p *streamParser) doReadHeaders() (int, error) {
	p.ioState = parserReadHeadersComplete
	if p.readBuf.RemainingCapacity() == 0 {
		p.readBuf.SetCapacity(p.readBuf.Capacity() + headerBufInitialSize)
	}
	return p.readFromSocket(p.readBuf.Data())
}

// Chromium delivers either a byte count or a socket error. A Go read
// with no progress is not EOF. A simultaneous error follows the bytes.
func (p *streamParser) readFromSocket(buf []byte) (int, error) {
	if p.pendingReadErr != nil {
		err := p.pendingReadErr
		p.pendingReadErr = nil
		return 0, err
	}
	return p.streamSocket.ReadAsync(buf, p.ioCallback)
}

func (p *streamParser) doReadHeadersComplete(result int, readErr error) error {
	if result < 0 || result > p.readBuf.RemainingCapacity() {
		result, readErr = 0, io.ErrUnexpectedEOF
	} else if result > 0 && readErr != nil {
		p.pendingReadErr, readErr = readErr, nil
	} else if result == 0 && readErr == nil {
		p.ioState = parserReadHeaders
		return nil
	}
	rv := p.handleReadHeaderResult(result, readErr)
	if p.ioState == parserReadHeaders {
		return rv
	}
	// CONNECT has no upload_error_. Keep the caller's response for
	// informational headers and release it after the final reply.
	if p.ioState == parserDone || p.response.headers == nil || p.response.headers.StatusCode/100 != 1 {
		p.response = nil
	}
	return rv
}

func (p *streamParser) handleReadHeaderResult(result int, readErr error) error {
	if result == 0 && (readErr == nil || readErr == io.EOF) {
		readErr = base.ERR_CONNECTION_CLOSED
	}
	if readErr == base.ERR_CONNECTION_CLOSED {
		if p.readBuf.Offset() == 0 {
			p.ioState = parserDone
			if !p.connectionIsReused {
				return base.ERR_EMPTY_RESPONSE
			}
			return readErr
		}
		// The synthetic CONNECT URL is always cryptographic.
		p.ioState = parserDone
		return base.ERR_RESPONSE_HEADERS_TRUNCATED
	}
	if readErr != nil {
		p.ioState = parserDone
		return readErr
	}
	p.readBuf.SetOffset(p.readBuf.Offset() + result)
	endOfHeaderOffset, err := p.findAndParseResponseHeaders(result)
	if err != nil {
		return err
	}
	if endOfHeaderOffset == -1 {
		p.ioState = parserReadHeaders
		if p.readBuf.Offset() >= maxHeaderBufSize {
			p.ioState = parserDone
			return base.ERR_RESPONSE_HEADERS_TOO_BIG
		}
	} else {
		p.calculateResponseBodySize()
		if p.responseBodyLength == 0 {
			extraBytes := p.readBuf.SpanBeforeOffset()[endOfHeaderOffset:]
			if len(extraBytes) != 0 {
				copy(p.readBuf.Everything(), extraBytes)
			}
			p.readBuf.SetCapacity(len(extraBytes))
			if p.response.headers.StatusCode/100 == 1 {
				p.responseHeaderStartOffset = -1
				p.responseBodyLength = -1
			} else {
				p.responseIsKeepAlive = p.response.headers.IsKeepAlive()
				p.ioState = parserDone
			}
			return nil
		}
		p.responseIsKeepAlive = p.response.headers.IsKeepAlive()
		p.readBufUnusedOffset = endOfHeaderOffset
	}
	return nil
}

func (p *streamParser) findAndParseResponseHeaders(newBytes int) (int, error) {
	endOffset := -1
	if p.responseHeaderStartOffset < 0 {
		p.responseHeaderStartOffset = locateStartOfStatusLine(p.readBuf.SpanBeforeOffset())
	}
	if p.responseHeaderStartOffset >= 0 {
		lowerBound := p.readBuf.Offset() - newBytes - 3
		if lowerBound < 0 {
			lowerBound = 0
		}
		searchStart := p.responseHeaderStartOffset
		if lowerBound > searchStart {
			searchStart = lowerBound
		}
		endOffset = locateEndOfHeaders(p.readBuf.SpanBeforeOffset(), searchStart)
	} else if p.readBuf.Offset() >= 8 {
		endOffset = 0
	}
	if endOffset < 0 {
		return -1, nil
	}
	if rv := p.parseResponseHeaders(endOffset); rv != nil {
		return -1, rv
	}
	return endOffset, nil
}

func (p *streamParser) parseResponseHeaders(endOffset int) error {
	var headers *ResponseHeaders
	if p.responseHeaderStartOffset >= 0 {
		headers = tryToCreate(string(p.readBuf.Everything()[:endOffset]))
		if headers == nil {
			return base.ERR_INVALID_HTTP_RESPONSE
		}
		p.hasSeenStatusLine = true
	} else {
		if p.hasSeenStatusLine {
			return base.ERR_INVALID_HTTP_RESPONSE
		}
		// The proxy constructs an HTTPS URL, so the HTTP-only ICY
		// exception for non-default ports cannot apply.
		scheme := p.url.Scheme()
		if url.DefaultPortForScheme(scheme) != p.url.EffectiveIntPort() {
			return base.ERR_INVALID_HTTP_RESPONSE
		}
		headers = parseRawHeaders("HTTP/0.9 200 OK")
	}
	if !headers.IsChunkEncoded() {
		if headersContainMultipleCopiesOfField(headers, "Content-Length") {
			return base.ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_LENGTH
		}
	}
	if headersContainMultipleCopiesOfField(headers, "Content-Disposition") {
		return base.ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_DISPOSITION
	}
	if headersContainMultipleCopiesOfField(headers, "Location") {
		return base.ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION
	}
	p.response.headers = headers
	if headers.Version == HTTP09 {
		p.response.connectionInfo = connectionHTTP09
	} else if headers.Version == HTTP10 {
		p.response.connectionInfo = connectionHTTP10
	} else if headers.Version == HTTP11 {
		p.response.connectionInfo = connectionHTTP11
	}
	return nil
}

func (p *streamParser) calculateResponseBodySize() {
	if p.response.headers.StatusCode/100 == 1 {
		p.responseBodyLength = 0
	} else {
		switch p.response.headers.StatusCode {
		case 204, 205, 304:
			p.responseBodyLength = 0
		}
	}
	if p.method == "HEAD" {
		p.responseBodyLength = 0
	}
	if p.responseBodyLength == -1 {
		if p.response.headers.IsChunkEncoded() {
			// No response body is read after a failed CONNECT and
			// a successful tunnel passes the socket to its caller.
			return
		}
		contentLength, ok := p.response.headers.GetContentLength()
		if ok {
			p.responseBodyLength = contentLength
		} else {
			p.responseBodyLength = -1
		}
	}
}

func (p *streamParser) isMoreDataBuffered() bool {
	return p.readBuf.Offset() > 0 && p.readBuf.Offset() > p.readBufUnusedOffset
}
