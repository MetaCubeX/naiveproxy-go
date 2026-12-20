// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_server_properties.cc in NaiveProxy v154.0.8037.49-5.

package serverproperties

import (
	"sync"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

const (
	maxServerInfoEntries                       = 500
	maxServersRequiringHTTP11Entries           = 100
	maxRecentlyBrokenAlternativeServiceEntries = 200
)

func normalizeSchemeHostPort(server url.SchemeHostPort) url.SchemeHostPort {
	if server.Scheme == "wss" {
		return url.NewSchemeHostPort("https", server.Host, server.Port, url.CheckCanonicalization)
	}
	if server.Scheme == "ws" {
		return url.NewSchemeHostPort("http", server.Host, server.Port, url.CheckCanonicalization)
	}
	return server
}

type ServerNetworkStats struct {
	SRTT              time.Duration
	BandwidthEstimate int64 // bits per second
}

type serverInfoMapKey struct {
	server                  url.SchemeHostPort
	networkAnonymizationKey netbase.NetworkAnonymizationKey
}

// Only the network measurements are populated for an explicit QUIC
// proxy. There is no HTTP origin advertising Alt-Svc on this path.
type serverInfo struct {
	serverNetworkStats *ServerNetworkStats
}

func (info serverInfo) empty() bool {
	return info.serverNetworkStats == nil
}

type serverInfoMap struct {
	*base.LRUCache[serverInfoMapKey, serverInfo]
}

func (m serverInfoMap) getOrPut(key serverInfoMapKey) *base.LRUEntry[serverInfoMapKey, serverInfo] {
	if it := m.Get(key); it != nil {
		return it
	}
	return m.Put(key, serverInfo{})
}

func (m serverInfoMap) eraseIfEmpty(it *base.LRUEntry[serverInfoMapKey, serverInfo]) *base.LRUEntry[serverInfoMapKey, serverInfo] {
	if it.Value.empty() {
		return m.Erase(it)
	}
	return it.Next()
}

// ServerProperties is shared by the HTTP/2 and QUIC pools of one network
// session. The outbound uses HTTPS origins and no persistent preferences.
type ServerProperties struct {
	mu                        sync.Mutex
	serverInfoMap             serverInfoMap
	serversRequiringHTTP11    *base.LRUCache[serverInfoMapKey, struct{}]
	brokenAlternativeServices brokenAlternativeServices
}

func NewServerProperties() *ServerProperties {
	return &ServerProperties{
		serverInfoMap:             serverInfoMap{base.NewLRUCache[serverInfoMapKey, serverInfo](maxServerInfoEntries)},
		serversRequiringHTTP11:    base.NewLRUCache[serverInfoMapKey, struct{}](maxServersRequiringHTTP11Entries),
		brokenAlternativeServices: newBrokenAlternativeServices(maxRecentlyBrokenAlternativeServiceEntries),
	}
}

func (p *ServerProperties) RequiresHTTP11(server url.SchemeHostPort, key netbase.NetworkAnonymizationKey) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.serversRequiringHTTP11.Empty() {
		return false
	}
	return p.requiresHTTP11Internal(normalizeSchemeHostPort(server), key)
}

func (p *ServerProperties) SetHTTP11Required(server url.SchemeHostPort, key netbase.NetworkAnonymizationKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.setHTTP11RequiredInternal(normalizeSchemeHostPort(server), key)
}

func (p *ServerProperties) MaybeForceHTTP11(server url.SchemeHostPort, key netbase.NetworkAnonymizationKey, alpnProtos *[]string) {
	if p.RequiresHTTP11(server, key) {
		*alpnProtos = []string{"http/1.1"}
	}
}

func (p *ServerProperties) MarkAlternativeServiceRecentlyBroken(service netbase.HostPortPair, key netbase.NetworkAnonymizationKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.brokenAlternativeServices.markRecentlyBroken(brokenAlternativeService{service, key})
}

func (p *ServerProperties) WasAlternativeServiceRecentlyBroken(service netbase.HostPortPair, key netbase.NetworkAnonymizationKey) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.brokenAlternativeServices.wasRecentlyBroken(brokenAlternativeService{service, key})
}

func (p *ServerProperties) ConfirmAlternativeService(service netbase.HostPortPair, key netbase.NetworkAnonymizationKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.brokenAlternativeServices.confirm(brokenAlternativeService{service, key})
}

func (p *ServerProperties) SetServerNetworkStats(server url.SchemeHostPort, key netbase.NetworkAnonymizationKey, stats ServerNetworkStats) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.setServerNetworkStatsInternal(normalizeSchemeHostPort(server), key, stats)
}

func (p *ServerProperties) ClearServerNetworkStats(server url.SchemeHostPort, key netbase.NetworkAnonymizationKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clearServerNetworkStatsInternal(normalizeSchemeHostPort(server), key)
}

func (p *ServerProperties) GetServerNetworkStats(server url.SchemeHostPort, key netbase.NetworkAnonymizationKey) *ServerNetworkStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.getServerNetworkStatsInternal(normalizeSchemeHostPort(server), key)
}

func (p *ServerProperties) requiresHTTP11Internal(server url.SchemeHostPort, key netbase.NetworkAnonymizationKey) bool {
	if server.Host == "" {
		return false
	}
	return p.serversRequiringHTTP11.Get(p.createServerInfoKey(server, key)) != nil
}

func (p *ServerProperties) setHTTP11RequiredInternal(server url.SchemeHostPort, key netbase.NetworkAnonymizationKey) {
	if server.Host == "" {
		return
	}
	p.serversRequiringHTTP11.Put(p.createServerInfoKey(server, key), struct{}{})
}

func (p *ServerProperties) setServerNetworkStatsInternal(server url.SchemeHostPort, key netbase.NetworkAnonymizationKey, stats ServerNetworkStats) {
	info := p.serverInfoMap.getOrPut(p.createServerInfoKey(server, key))
	changed := info.Value.serverNetworkStats == nil || *info.Value.serverNetworkStats != stats
	if changed {
		info.Value.serverNetworkStats = &stats
	}
}

func (p *ServerProperties) clearServerNetworkStatsInternal(server url.SchemeHostPort, key netbase.NetworkAnonymizationKey) {
	info := p.serverInfoMap.Peek(p.createServerInfoKey(server, key))
	if info == nil || info.Value.serverNetworkStats == nil {
		return
	}
	info.Value.serverNetworkStats = nil
	if info.Value.empty() {
		p.serverInfoMap.eraseIfEmpty(info)
	}
}

func (p *ServerProperties) getServerNetworkStatsInternal(server url.SchemeHostPort, key netbase.NetworkAnonymizationKey) *ServerNetworkStats {
	info := p.serverInfoMap.Get(p.createServerInfoKey(server, key))
	if info == nil || info.Value.serverNetworkStats == nil {
		return nil
	}
	// Return a snapshot since another goroutine can replace the entry.
	stats := *info.Value.serverNetworkStats
	return &stats
}

func (p *ServerProperties) createServerInfoKey(server url.SchemeHostPort, key netbase.NetworkAnonymizationKey) serverInfoMapKey {
	// Naive enables PartitionConnectionsByNetworkIsolationKey at startup.
	return serverInfoMapKey{server, key}
}
