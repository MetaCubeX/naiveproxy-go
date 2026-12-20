// Copyright 2024 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/tools/naive/naive_config.{h,cc} in NaiveProxy v154.0.8037.49-5.

package naive

import (
	"errors"
	"runtime"
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// Options is the typed subset of the input dictionary. Durations are
// integer seconds. Zero denotes an omitted numeric key in the Go API.
type Options struct {
	InsecureConcurrency int
	TunnelTimeout       int
	IdleTimeout         int
	ExtraHeaders        string
	Proxy               string
}

func myProxyURIToProxyServer(uri string) netbase.ProxyServer {
	if strings.HasPrefix(uri, "quic://") {
		return netbase.ProxySchemeHostAndPortToProxyServer(netbase.SchemeQUIC, uri[7:])
	}
	return netbase.ProxyURIToProxyServer(uri, netbase.SchemeInvalid)
}

type perProxyConfig struct {
	originsToForceQUICOn map[url.SchemeHostPort]struct{}
	authStore            map[url.SchemeHostPort]netbase.AuthCredentials
}

// Config is the single-proxy part of NaiveConfig. Timeouts are signed
// integer seconds until they become TimeDeltas in NewProxy.
type Config struct {
	insecureConcurrency int
	tunnelTimeout       int
	idleTimeout         int
	extraHeaders        http.RequestHeaders
	ProxyChain          netbase.ProxyChain
	proxyConfig         perProxyConfig
}

func defaultConfig(android bool) Config {
	c := Config{insecureConcurrency: 1}
	if android {
		c.tunnelTimeout = 600
		c.idleTimeout = 300
	} else {
		c.tunnelTimeout = 1800
		c.idleTimeout = 600
	}
	return c
}

func NewConfig() Config { return defaultConfig(runtime.GOOS == "android") }

func (c *Config) Parse(value Options) error {
	if v := value.InsecureConcurrency; v != 0 {
		c.insecureConcurrency = v
		if c.insecureConcurrency < 1 {
			return errors.New("naive: invalid insecure-concurrency")
		}
	}
	if v := value.TunnelTimeout; v != 0 {
		c.tunnelTimeout = v
		if c.tunnelTimeout < 1 {
			return errors.New("naive: invalid tunnel-timeout")
		}
	}
	if v := value.IdleTimeout; v != 0 {
		c.idleTimeout = v
		if c.idleTimeout < 1 {
			return errors.New("naive: invalid idle-timeout")
		}
	}
	if str := value.ExtraHeaders; str != "" {
		c.extraHeaders.AddHeadersFromString(str)
	}

	// The outbound supplies exactly one nonempty proxy string.
	str := value.Proxy
	if str == "" {
		return errors.New("naive: invalid proxy argument")
	}
	proxyURIList := base.NewStringViewTokenizer(str, ",")
	var proxyServers []netbase.ProxyServer
	var proxyConfig perProxyConfig
	seenTCP := false
	for proxyURIList.GetNext() {
		token := proxyURIList.Token()
		proxyURL := url.NewGURL(token)

		proxyUser, proxyPass := netbase.GetIdentityFromURL(proxyURL)
		var removeAuth url.Replacements
		removeAuth.ClearUsername()
		removeAuth.ClearPassword()
		urlNoAuth := proxyURL.ReplaceComponents(&removeAuth)
		proxyURI := urlNoAuth.GetWithEmptyPath().Spec()
		if proxyURI != "" && proxyURI[len(proxyURI)-1] == '/' {
			proxyURI = proxyURI[:len(proxyURI)-1]
		}

		proxyServers = append(proxyServers, myProxyURIToProxyServer(proxyURI))
		last := proxyServers[len(proxyServers)-1]
		if last.IsQUIC() {
			if seenTCP {
				return errors.New("naive: QUIC proxy cannot follow TCP-based proxies")
			}
			if proxyConfig.originsToForceQUICOn == nil {
				proxyConfig.originsToForceQUICOn = make(map[url.SchemeHostPort]struct{})
			}
			proxyConfig.originsToForceQUICOn[url.SchemeHostPortFromURL(proxyURL)] = struct{}{}
		} else if last.IsHTTPS() || last.IsHTTP() {
			seenTCP = true
		} else {
			return errors.New("naive: invalid server name")
		}

		auth := netbase.NewAuthCredentials(proxyUser, proxyPass)
		if !auth.Empty() {
			proxyURL := token
			if strings.HasPrefix(proxyURL, "quic://") {
				proxyURL = "https" + proxyURL[4:]
			}
			if proxyConfig.authStore == nil {
				proxyConfig.authStore = make(map[url.SchemeHostPort]netbase.AuthCredentials)
			}
			proxyConfig.authStore[url.SchemeHostPortFromURL(url.NewGURL(proxyURL))] = auth
		}
	}

	var proxyChain netbase.ProxyChain
	hasQUIC := false
	for _, server := range proxyServers {
		if server.IsQUIC() {
			hasQUIC = true
			break
		}
	}
	if hasQUIC {
		proxyChain = netbase.ProxyChainForIPProtection(proxyServers)
	} else {
		proxyChain = netbase.NewProxyChain(proxyServers)
	}
	if !proxyChain.IsValid() {
		return errors.New("naive: invalid proxy chain")
	}
	c.ProxyChain = proxyChain
	c.proxyConfig = proxyConfig
	return nil
}
