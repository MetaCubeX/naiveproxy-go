// Copyright 2025 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/tools/naive/preamble_getter.{h,cc} in NaiveProxy v154.0.8037.49-5.

package naive

import (
	"context"
	"io"
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/components/embedder_support"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/filter"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

const preambleBufferSize = 64 * 1024

func serializeHeaderString(value http.Item) string {
	result, _ := http.SerializeItem(value)
	return result
}

// The socket is a Go Reader. When it supplies a prefix and an error
// together, deliver the error on the next SourceStream read.
type preambleGetterSourceStream struct {
	socket           netbase.AsyncStream
	pendingReadError error
	dest             []byte
	callback         func(int, error)
}

func (s *preambleGetterSourceStream) ReadData(dest []byte, callback func(int, error)) (int, error) {
	if len(dest) == 0 {
		return 0, nil
	}
	if err := s.pendingReadError; err != nil {
		s.pendingReadError = nil
		return s.readResult(0, err)
	}
	for {
		n, err := s.socket.ReadAsync(dest, s.onReadComplete)
		if err == netbase.ERR_IO_PENDING {
			s.dest, s.callback = dest, callback
			return 0, err
		}
		if n != 0 || err != nil {
			return s.readResult(n, err)
		}
	}
}

func (s *preambleGetterSourceStream) onReadComplete(n int, err error) {
	dest, callback := s.dest, s.callback
	s.dest, s.callback = nil, nil
	// A Go Reader may report no progress before the first bytes.
	if n == 0 && err == nil {
		n, err = s.ReadData(dest, callback)
		if err != netbase.ERR_IO_PENDING {
			callback(n, err)
		}
		return
	}
	callback(s.readResult(n, err))
}

func (s *preambleGetterSourceStream) readResult(n int, err error) (int, error) {
	if n > 0 {
		s.pendingReadError = err
		return n, nil
	}
	if err == io.EOF {
		return 0, nil
	}
	return 0, err
}

type preambleState uint8

const (
	preambleConnectServerComplete preambleState = iota
	preambleRead
	preambleReadComplete
	preambleNone
)

type preambleRequest struct {
	path               string
	ext                string
	nextState          preambleState
	serverSocketHandle http.ClientSocketHandle
	upstream           filter.SourceStream
	readBuffer         []byte
	lastContent        string
	callback           func(error)

	index   int
	pending *preambleJob
}

type preambleGetter struct {
	proxyServer             netbase.ProxyServer
	session                 *http.NetworkSession
	networkAnonymizationKey netbase.NetworkAnonymizationKey
	delegate                *proxyDelegate
	requests                []*preambleRequest
	root                    url.GURL
	secChUA                 string
	secChUAMobile           string
	secChUAPlatform         string
	userAgent               string

	ctx    context.Context
	cancel context.CancelFunc
}

func newPreambleGetter(ctx context.Context, session *http.NetworkSession, networkAnonymizationKey netbase.NetworkAnonymizationKey, delegate *proxyDelegate) *preambleGetter {
	ctx, cancel := context.WithCancel(ctx)
	g := &preambleGetter{session: session, networkAnonymizationKey: networkAnonymizationKey, delegate: delegate, ctx: ctx, cancel: cancel}
	if session.Chain.IsDirect() {
		panic("preamble requires a proxy")
	}
	g.proxyServer = session.Chain.Last()
	if !g.proxyServer.IsSecureHTTPLike() {
		panic("preamble requires a secure HTTP proxy")
	}
	g.requests = append(g.requests, &preambleRequest{nextState: preambleNone})
	g.requests[0].path = "/"
	g.root = url.NewGURL("https://" + g.proxyServer.HostPortPair().ToString()).GetAsReferrer()
	uaMetadata := embedder_support.GetUserAgentMetadata(false)
	g.secChUA = uaMetadata.SerializeBrandMajorVersionList()
	g.secChUAMobile = serializeHeaderString(uaMetadata.Mobile)
	g.secChUAPlatform = serializeHeaderString(uaMetadata.Platform)
	g.userAgent = embedder_support.GetUserAgent()
	return g
}

func (g *preambleGetter) onIOComplete(ctx context.Context, req *preambleRequest, n int, result error) {
	if ctx.Err() != nil || req.pending == nil {
		return
	}
	if rv := g.doLoop(req, n, result); rv != netbase.ERR_IO_PENDING {
		g.finishJob(req)
		g.doCallback(req, rv)
	}
}

func (g *preambleGetter) doLoop(req *preambleRequest, result int, rv error) error {
	for {
		state := req.nextState
		req.nextState = preambleNone
		switch state {
		case preambleConnectServerComplete:
			rv = g.doConnectServerComplete(req, rv)
		case preambleRead:
			result, rv = g.doRead(req)
		case preambleReadComplete:
			rv = g.doReadComplete(req, result, rv)
		default:
			rv = netbase.ERR_UNEXPECTED
		}
		if rv == netbase.ERR_IO_PENDING || req.nextState == preambleNone {
			break
		}
	}
	return rv
}

func (p *preambleGetter) addRootHeaders(headers *http.RequestHeaders) {
	headers.SetHeader("_method", "GET")
	headers.SetHeader("_path", "/")

	headers.SetHeader("sec-ch-ua", p.secChUA)
	headers.SetHeader("sec-ch-ua-mobile", p.secChUAMobile)
	headers.SetHeader("sec-ch-ua-platform", p.secChUAPlatform)
	headers.SetHeader("upgrade-insecure-requests", "1")
	headers.SetHeader("user-agent", p.userAgent)

	headers.SetHeader("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")

	headers.SetHeader("sec-fetch-site", "none")
	headers.SetHeader("sec-fetch-mode", "navigate")
	headers.SetHeader("sec-fetch-user", "?1")
	headers.SetHeader("sec-fetch-dest", "document")

	headers.SetHeader("accept-encoding", "gzip, deflate, br, zstd")
	headers.SetHeader("accept-language", "en-US,en;q=0.9")
	headers.SetHeader("priority", "u=0, i")
}

func (p *preambleGetter) addHeaders(path, ext string, headers *http.RequestHeaders) {
	if ext == "css" || ext == "js" {
		headers.SetHeader("_method", "GET")
	} else {
		headers.SetHeader("_method", "HEAD")
	}
	headers.SetHeader("_path", path)

	headers.SetHeader("sec-ch-ua-platform", p.secChUAPlatform)
	headers.SetHeader("user-agent", p.userAgent)
	headers.SetHeader("sec-ch-ua", p.secChUA)
	headers.SetHeader("sec-ch-ua-mobile", p.secChUAMobile)

	if ext == "css" {
		headers.SetHeader("accept", "text/css,*/*;q=0.1")
	} else if ext == "js" {
		headers.SetHeader("accept", "*/*")
	} else {
		headers.SetHeader("accept", "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8")
	}

	headers.SetHeader("sec-fetch-site", "same-origin")
	headers.SetHeader("sec-fetch-mode", "no-cors")
	if ext == "css" {
		headers.SetHeader("sec-fetch-dest", "style")
	} else if ext == "js" {
		headers.SetHeader("sec-fetch-dest", "script")
	} else {
		headers.SetHeader("sec-fetch-dest", "image")
	}
	headers.SetHeader("referer", p.root.Spec())

	headers.SetHeader("accept-encoding", "gzip, deflate, br, zstd")
	headers.SetHeader("accept-language", "en-US,en;q=0.9")
	if ext == "css" {
		headers.SetHeader("priority", "u=0")
	} else if ext == "js" {
		headers.SetHeader("priority", "u=2")
	} else {
		headers.SetHeader("priority", "i")
	}
}

// The socket handle either returns an immediate result or transfers
// completion to onIOComplete on the same network sequence.
func (g *preambleGetter) start(callback func(error), preambleIndex int) error {
	if err := g.ctx.Err(); err != nil {
		return err
	}
	req := g.requests[preambleIndex]
	if req.pending != nil {
		g.cancelJob(req, false)
	}
	req.nextState = preambleConnectServerComplete
	// The delegate and callback keep the original index. SchemeHostPort
	// narrows only the synthetic port passed to the proxy socket.
	endpoint := url.NewSchemeHostPort("http", "preamble", uint16(preambleIndex), url.AlreadyCanonicalized)
	if !endpoint.IsValid() {
		panic("invalid preamble endpoint")
	}

	req.callback = callback

	var headers http.RequestHeaders
	if preambleIndex == 0 {
		g.addRootHeaders(&headers)
	} else {
		g.addHeaders(req.path, req.ext, &headers)
	}
	g.delegate.setPreambleRequestHeaders(g.proxyServer, preambleIndex, headers)

	priority := spdy.Lowest
	if req.path == "/" || req.ext == "css" {
		priority = spdy.Highest
	} else if req.ext == ".js" {
		// The pool check includes the dot in PreambleGetter::Start.
		priority = spdy.Low
	}

	ctx, cancel := context.WithCancel(g.ctx)
	req.pending = &preambleJob{ctx: ctx, cancel: cancel}
	rv := g.session.InitSocketHandleForHTTPRequest(
		ctx, endpoint, socket.LoadNormal, priority, g.networkAnonymizationKey,
		&req.serverSocketHandle, func(result error) { g.onIOComplete(ctx, req, 0, result) })
	if rv != netbase.ERR_IO_PENDING {
		req.callback = nil
		g.finishJob(req)
	}
	return rv
}

func (g *preambleGetter) doConnectServerComplete(req *preambleRequest, result error) error {
	if result != nil {
		return result
	}
	headers := g.delegate.getPreambleResponseHeaders(g.proxyServer, req.index)
	if headers == nil {
		return netbase.ERR_INVALID_ARGUMENT
	}

	req.upstream = &preambleGetterSourceStream{socket: req.serverSocketHandle.Conn()}
	if req.index == 0 {
		types := filter.GetContentEncodingTypes(headers)
		req.upstream = filter.CreateDecodingSourceStream(req.upstream, types)
	}
	req.nextState = preambleRead
	return nil
}

func (g *preambleGetter) doCallback(req *preambleRequest, result error) {
	if req.callback != nil {
		callback := req.callback
		req.callback = nil
		callback(result)
	}
	req.readBuffer = nil
}

func (g *preambleGetter) doRead(req *preambleRequest) (int, error) {
	req.nextState = preambleReadComplete
	readSize := preambleBufferSize
	// The completed read returns ownership before the next DoRead.
	if req.readBuffer == nil {
		req.readBuffer = make([]byte, readSize)
	}
	ctx := req.pending.ctx
	return req.upstream.ReadData(req.readBuffer[:readSize], func(n int, err error) {
		g.onIOComplete(ctx, req, n, err)
	})
}

func consumeAttrValue(input string, i *int) (string, bool) {
	pos := *i
	for pos < len(input) && base.IsASCIIWhitespace(input[pos]) {
		pos++
	}
	if pos >= len(input) || input[pos] != '=' {
		if pos < len(input) {
			pos++
		}
		*i = pos
		return "", false
	}
	pos++
	for pos < len(input) && base.IsASCIIWhitespace(input[pos]) {
		pos++
	}
	if pos >= len(input) {
		*i = pos
		return "", false
	}
	var value string
	if input[pos] == '"' || input[pos] == '\'' {
		quote := input[pos]
		pos++
		start := pos
		for pos < len(input) && input[pos] != quote {
			pos++
		}
		value = input[start:pos]
		if pos < len(input) {
			pos++
		}
	} else {
		start := pos
		for pos < len(input) && !base.IsASCIIWhitespace(input[pos]) && input[pos] != '>' {
			pos++
		}
		value = input[start:pos]
	}
	*i = pos
	return value, true
}

func startsWithTag(tag, name string) bool {
	return base.StartsWithCaseInsensitiveASCII(tag, name)
}

func extractLinkAndScriptURLs(html string) []string {
	var results []string
	for pos := 0; pos < len(html); {
		lt := strings.IndexByte(html[pos:], '<')
		if lt < 0 {
			break
		}
		lt += pos
		gt := strings.IndexByte(html[lt:], '>')
		if gt < 0 {
			break
		}
		gt += lt
		tag := base.TrimWhitespaceASCII(html[lt+1:gt], base.TrimLeading)
		isLink := startsWithTag(tag, "link")
		isScript := startsWithTag(tag, "script")
		isImg := startsWithTag(tag, "img")
		if !isLink && !isScript && !isImg {
			pos = gt + 1
			continue
		}
		i := 0
		for i < len(tag) {
			for i < len(tag) && base.IsASCIIWhitespace(tag[i]) {
				i++
			}
			nameStart := i
			for i < len(tag) && !base.IsASCIIWhitespace(tag[i]) && tag[i] != '=' {
				i++
			}
			attr := tag[nameStart:i]
			if isLink && base.EqualsCaseInsensitiveASCII(attr, "href") {
				if value, ok := consumeAttrValue(tag, &i); ok {
					results = append(results, value)
				}
			} else if isScript && base.EqualsCaseInsensitiveASCII(attr, "src") {
				if value, ok := consumeAttrValue(tag, &i); ok {
					results = append(results, value)
				}
			} else if isImg && base.EqualsCaseInsensitiveASCII(attr, "src") {
				if value, ok := consumeAttrValue(tag, &i); ok {
					results = append(results, value)
				}
			} else {
				tmp := i
				if _, ok := consumeAttrValue(tag, &tmp); ok {
					i = tmp
				} else if i < len(tag) {
					i++
				}
			}
		}
		pos = gt + 1
	}
	return results
}

func (g *preambleGetter) doReadComplete(req *preambleRequest, result int, readErr error) error {
	if result <= 0 {
		return readErr
	}
	if req.index != 0 {
		return nil
	}

	newData := string(req.readBuffer[:result])
	req.lastContent += newData
	links := extractLinkAndScriptURLs(req.lastContent)
	req.lastContent = newData
	for _, link := range links {
		gurl := g.root.Resolve(link)
		if !gurl.IsValid() {
			continue
		}
		if gurl.Host() != g.proxyServer.GetHost() || gurl.EffectiveIntPort() != int(g.proxyServer.GetPort()) {
			continue
		}
		path := gurl.PathForRequestPiece()
		added := false
		for _, r := range g.requests {
			if r.path == path {
				added = true
				break
			}
		}
		if added {
			continue
		}
		filename := gurl.ExtractFileName()
		ext := ""
		if pos := strings.LastIndexByte(filename, '.'); pos >= 0 {
			ext = filename[pos+1:]
		}
		extOK := false
		for _, pat := range [...]string{"css", "js", "png", "gif", "jpg", "jpeg", "webp", "bmp", "avif", "jxl"} {
			if ext == pat {
				extOK = true
				break
			}
		}
		if !extOK {
			continue
		}

		index := len(g.requests)
		g.requests = append(g.requests, &preambleRequest{index: index, path: path, ext: ext})
		_ = g.start(nil, index)
	}

	req.nextState = preambleRead
	return nil
}

func (g *preambleGetter) startOne() error {
	if len(g.requests) == 0 {
		return nil
	}
	index, err := base.RandIntInclusive(g.delegate.entropy, 0, len(g.requests)-1)
	if err != nil {
		return err
	}
	return g.start(nil, index)
}
