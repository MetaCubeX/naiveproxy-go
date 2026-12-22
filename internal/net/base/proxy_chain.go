// Copyright 2023 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/proxy_chain.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

import chromium "github.com/metacubex/naiveproxy-go/internal/base"

// ProxyChain has value semantics. The outbound accepts only direct and
// single-hop chains, so keep the optional list inline. Session keys can
// compare the entire chain, including the ID of an empty prefix.
type ProxyChain struct {
	proxyServerList     [1]ProxyServer
	length              int
	valid               bool
	ipProtectionChainID int
}

const (
	notIPProtectionChainID     = -1
	defaultIPProtectionChainID = 0
)

// Naive's build.sh sets enable_quic_proxy_support=true.
func shouldAllowQUICForAllChains() bool { return true }

func NewProxyChain(proxyServerList []ProxyServer) ProxyChain {
	return newProxyChainWithID(proxyServerList, notIPProtectionChainID)
}

func DirectProxyChain() ProxyChain { return NewProxyChain([]ProxyServer{}) }

func ProxyChainForIPProtection(proxyServerList []ProxyServer) ProxyChain {
	return newProxyChainWithID(proxyServerList, defaultIPProtectionChainID)
}

func (c ProxyChain) GetProxyServer(chainIndex int) ProxyServer {
	return c.proxyServerList[:c.length][chainIndex]
}

func (c ProxyChain) Prefix(length int) ProxyChain {
	chain := newProxyChainWithID(c.proxyServerList[:c.length:c.length][:length], c.ipProtectionChainID)
	chromium.Check(chain.IsValid(), "invalid proxy chain prefix")
	return chain
}

func (c ProxyChain) Last() ProxyServer { return c.GetProxyServer(c.length - 1) }
func (c ProxyChain) Length() int       { return c.length }

func (c ProxyChain) isSingleProxy() bool { return c.valid && c.length == 1 }
func (c ProxyChain) IsDirect() bool      { return c.valid && c.length == 0 }
func (c ProxyChain) IsValid() bool       { return c.valid }

func (c ProxyChain) isForIPProtection() bool {
	return c.valid && c.ipProtectionChainID != notIPProtectionChainID
}

func newProxyChainWithID(proxyServerList []ProxyServer, ipProtectionChainID int) ProxyChain {
	if proxyServerList == nil || len(proxyServerList) > 1 {
		return ProxyChain{}
	}
	chain := ProxyChain{length: len(proxyServerList), valid: true, ipProtectionChainID: ipProtectionChainID}
	copy(chain.proxyServerList[:], proxyServerList)
	if !chain.isValidInternal() {
		chain = ProxyChain{}
	}
	return chain
}

func (c ProxyChain) isValidInternal() bool {
	if !c.valid {
		return false
	}
	if c.IsDirect() {
		return true
	}
	shouldAllowQUIC := c.isForIPProtection() || shouldAllowQUICForAllChains()
	if c.isSingleProxy() {
		isValid := c.proxyServerList[0].IsValid()
		if c.proxyServerList[0].IsQUIC() {
			isValid = isValid && shouldAllowQUIC
		}
		return isValid
	}
	// Config supplies exactly one hop and never accepts a proxy chain URI.
	return false
}
