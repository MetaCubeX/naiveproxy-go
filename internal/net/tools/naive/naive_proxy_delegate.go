// Copyright 2020 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/tools/naive/naive_proxy_delegate.cc in NaiveProxy v154.0.8037.49-5.

package naive

import (
	"io"
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
)

// All tunnels of a client share one delegate. Padding and preamble
// state are indexed by proxy server across network partitions.
type proxyDelegate struct {
	extraHeaders                    http.RequestHeaders
	paddingTypeByServer             map[netbase.ProxyServer]paddingType
	preambleRequestHeadersByServer  map[netbase.ProxyServer][]http.RequestHeaders
	preambleResponseHeadersByServer map[netbase.ProxyServer][]*http.ResponseHeaders

	mu      sync.Mutex
	entropy io.Reader
}

func newProxyDelegate(extraHeaders http.RequestHeaders, supportedPaddingTypes []paddingType) *proxyDelegate {
	d := &proxyDelegate{
		extraHeaders:                    extraHeaders.Clone(),
		paddingTypeByServer:             make(map[netbase.ProxyServer]paddingType),
		preambleRequestHeadersByServer:  make(map[netbase.ProxyServer][]http.RequestHeaders),
		preambleResponseHeadersByServer: make(map[netbase.ProxyServer][]*http.ResponseHeaders),
	}
	initializeNonindexCodes()
	paddingTypeStrs := make([]string, 0, len(supportedPaddingTypes))
	for _, padding := range supportedPaddingTypes {
		paddingTypeStrs = append(paddingTypeStrs, padding.String())
	}
	d.extraHeaders.SetHeader(paddingTypeRequestHeader, base.JoinString(paddingTypeStrs, ", "))
	return d
}

func (d *proxyDelegate) OnBeforeTunnelRequest(proxyChain netbase.ProxyChain, chainIndex int) (http.RequestHeaders, error) {
	var extraHeaders http.RequestHeaders
	if proxyChain.IsDirect() {
		return extraHeaders, nil
	}
	proxyServer := proxyChain.GetProxyServer(chainIndex)
	if chainIndex != proxyChain.Length()-1 {
		return extraHeaders, nil
	}

	n, err := base.RandIntInclusive(d.entropy, 16, 32)
	if err != nil {
		return nil, err
	}
	padding := make([]byte, n)
	bits, err := base.RandUint64(d.entropy)
	if err != nil {
		return nil, err
	}
	fillNonindexHeaderValue(bits, padding)
	extraHeaders.SetHeader(paddingHeader, string(padding))
	d.mu.Lock()
	_, known := d.paddingTypeByServer[proxyServer]
	d.mu.Unlock()
	if known {
		extraHeaders.SetHeader("fastopen", "1")
	}
	extraHeaders.MergeFrom(d.extraHeaders)
	return extraHeaders, nil
}

func (d *proxyDelegate) OnBeforePreambleRequest(proxyChain netbase.ProxyChain, proxyIndex, preambleIndex int, header *http.RequestHeaders) {
	if proxyChain.IsDirect() {
		panic("preamble requires a proxy")
	}
	if proxyIndex != proxyChain.Length()-1 {
		panic("preamble requires the last proxy")
	}
	proxyServer := proxyChain.GetProxyServer(proxyIndex)
	if !proxyServer.IsSecureHTTPLike() {
		panic("preamble requires a secure HTTP proxy")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	headers, ok := d.preambleRequestHeadersByServer[proxyServer]
	if !ok {
		return
	}
	if preambleIndex < 0 || preambleIndex >= len(headers) {
		return
	}
	*header = headers[preambleIndex].Clone()
}

func (d *proxyDelegate) OnPreambleHeadersReceived(proxyChain netbase.ProxyChain, proxyIndex, preambleIndex int, responseHeaders *http.ResponseHeaders) {
	if proxyChain.IsDirect() {
		panic("preamble requires a proxy")
	}
	if proxyIndex != proxyChain.Length()-1 {
		panic("preamble requires the last proxy")
	}
	proxyServer := proxyChain.GetProxyServer(proxyIndex)
	if !proxyServer.IsSecureHTTPLike() {
		panic("preamble requires a secure HTTP proxy")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	headers := d.preambleResponseHeadersByServer[proxyServer]
	if preambleIndex >= len(headers) {
		headers = append(headers, make([]*http.ResponseHeaders, preambleIndex+1-len(headers))...)
		d.preambleResponseHeadersByServer[proxyServer] = headers
	}
	headers[preambleIndex] = responseHeaders
}

func parsePaddingHeaders(headers *http.ResponseHeaders) (paddingType, bool) {
	hasPadding := headers.HasHeader(paddingHeader)
	paddingTypeReply, ok := headers.GetNormalizedHeader(paddingTypeReplyHeader)
	if !ok {
		// Legacy peers reply with only the padding header.
		if hasPadding {
			return paddingVariant1, true
		} else {
			return paddingNone, true
		}
	}
	return parsePaddingType(paddingTypeReply)
}

func (d *proxyDelegate) OnTunnelHeadersReceived(proxyChain netbase.ProxyChain, chainIndex int, responseHeaders *http.ResponseHeaders) error {
	if proxyChain.IsDirect() {
		return nil
	}
	proxyServer := proxyChain.GetProxyServer(chainIndex)
	if chainIndex != proxyChain.Length()-1 {
		return nil
	}

	newPaddingType, ok := parsePaddingHeaders(responseHeaders)
	if !ok {
		return netbase.ERR_INVALID_RESPONSE
	}
	d.mu.Lock()
	paddingType, known := d.paddingTypeByServer[proxyServer]
	if !known || paddingType != newPaddingType {
		d.paddingTypeByServer[proxyServer] = newPaddingType
	}
	d.mu.Unlock()
	return nil
}

func (d *proxyDelegate) getProxyChainPaddingType(proxyChain netbase.ProxyChain) (paddingType, bool) {
	if proxyChain.IsDirect() {
		return paddingNone, true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	padding, ok := d.paddingTypeByServer[proxyChain.Last()]
	return padding, ok
}

func (d *proxyDelegate) setPreambleRequestHeaders(proxyServer netbase.ProxyServer, preambleIndex int, header http.RequestHeaders) {
	d.mu.Lock()
	defer d.mu.Unlock()
	headers := d.preambleRequestHeadersByServer[proxyServer]
	if preambleIndex >= len(headers) {
		headers = append(headers, make([]http.RequestHeaders, preambleIndex+1-len(headers))...)
		d.preambleRequestHeadersByServer[proxyServer] = headers
	}
	headers[preambleIndex] = header.Clone()
}

func (d *proxyDelegate) getPreambleResponseHeaders(proxyServer netbase.ProxyServer, preambleIndex int) *http.ResponseHeaders {
	d.mu.Lock()
	defer d.mu.Unlock()
	headers, ok := d.preambleResponseHeadersByServer[proxyServer]
	if !ok {
		return nil
	}
	if preambleIndex < 0 || preambleIndex >= len(headers) {
		return nil
	}
	return headers[preambleIndex]
}
