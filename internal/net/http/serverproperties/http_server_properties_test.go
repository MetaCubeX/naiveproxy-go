package serverproperties

import (
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func TestHTTP11RequiredCapacity(t *testing.T) {
	props := NewServerProperties()
	origin := url.CheckedHTTPSOrigin("proxy.test", 443)
	keys := make([]base.NetworkAnonymizationKey, maxServersRequiringHTTP11Entries)
	for i := range keys {
		keys[i] = base.CreateTransient()
		props.SetHTTP11Required(origin, keys[i])
	}
	if !props.RequiresHTTP11(origin, keys[0]) {
		t.Fatal("first key evicted before capacity")
	}
	props.SetHTTP11Required(origin, keys[2])
	props.SetHTTP11Required(origin, base.CreateTransient())
	if !props.RequiresHTTP11(origin, keys[0]) || props.RequiresHTTP11(origin, keys[1]) || !props.RequiresHTTP11(origin, keys[2]) {
		t.Fatal("lookups and updates must both refresh recency")
	}
	if props.RequiresHTTP11(url.CheckedHTTPSOrigin("proxy.test", 444), keys[0]) {
		t.Fatal("mixed different origins")
	}
}

func TestNormalizeSchemeHostPort(t *testing.T) {
	p := NewServerProperties()
	key := base.CreateTransient()
	for _, pair := range [][2]string{{"ws", "http"}, {"wss", "https"}} {
		ws := url.NewSchemeHostPort(pair[0], "proxy.test", 8443, url.CheckCanonicalization)
		http := url.NewSchemeHostPort(pair[1], "proxy.test", 8443, url.CheckCanonicalization)
		if p.RequiresHTTP11(ws, key) {
			t.Fatalf("unexpected fallback for %s", ws.Scheme)
		}
		p.SetHTTP11Required(ws, key)
		if !p.RequiresHTTP11(http, key) || !p.RequiresHTTP11(ws, key) {
			t.Fatalf("HTTP/1.1 fallback did not normalize %s", ws.Scheme)
		}
		stats := ServerNetworkStats{SRTT: 23 * time.Millisecond}
		p.SetServerNetworkStats(ws, key, stats)
		if got := p.GetServerNetworkStats(http, key); got == nil || *got != stats {
			t.Fatalf("network stats did not normalize %s", ws.Scheme)
		}
		p.ClearServerNetworkStats(ws, key)
		if p.GetServerNetworkStats(http, key) != nil {
			t.Fatalf("network stats not cleared for %s", ws.Scheme)
		}
	}
}

func TestHTTP11RequiredInvalidOrigin(t *testing.T) {
	p := NewServerProperties()
	key := base.CreateTransient()
	invalid := url.CheckedHTTPSOrigin("2001:db8::1", 443)
	p.SetHTTP11Required(invalid, key)
	if !p.serversRequiringHTTP11.Empty() || p.RequiresHTTP11(invalid, key) {
		t.Fatal("noncanonical origin was recorded")
	}
}

func TestNetworkStatsRecencyAndClear(t *testing.T) {
	p := NewServerProperties()
	server := url.CheckedHTTPSOrigin("proxy.test", 443)
	other := url.CheckedHTTPSOrigin("proxy.test", 8443)
	keys := make([]base.NetworkAnonymizationKey, 500)
	stats := ServerNetworkStats{SRTT: 39 * time.Millisecond, BandwidthEstimate: 100000}
	for i := range keys {
		keys[i] = base.CreateTransient()
		p.SetServerNetworkStats(server, keys[i], stats)
	}
	got := p.GetServerNetworkStats(server, keys[0])
	if got == nil || *got != stats || p.GetServerNetworkStats(other, keys[0]) != nil {
		t.Fatal("measurement not scoped by origin and network key")
	}
	p.SetServerNetworkStats(server, keys[1], stats)
	p.SetServerNetworkStats(other, keys[0], ServerNetworkStats{})
	if p.GetServerNetworkStats(server, keys[2]) != nil || p.GetServerNetworkStats(server, keys[1]) == nil || p.GetServerNetworkStats(server, keys[0]) == nil {
		t.Fatal("read or unchanged update did not promote the entry")
	}
	p.ClearServerNetworkStats(server, keys[0])
	p.ClearServerNetworkStats(server, keys[0])
	if p.serverInfoMap.Size() != 499 || p.GetServerNetworkStats(server, keys[0]) != nil || p.GetServerNetworkStats(other, keys[0]) == nil {
		t.Fatal("Clear did not erase exactly one entry")
	}
}

func TestRecentlyBrokenRecencyAndConfirmation(t *testing.T) {
	p := NewServerProperties()
	service := base.HostPortPair{Host: "proxy.test", Port: 443}
	other := base.HostPortPair{Host: "proxy.test", Port: 8443}
	keys := make([]base.NetworkAnonymizationKey, 200)
	for i := range keys {
		keys[i] = base.CreateTransient()
		p.MarkAlternativeServiceRecentlyBroken(service, keys[i])
	}
	if !p.WasAlternativeServiceRecentlyBroken(service, keys[0]) || p.WasAlternativeServiceRecentlyBroken(other, keys[0]) {
		t.Fatal("service not scoped by endpoint")
	}
	p.MarkAlternativeServiceRecentlyBroken(service, keys[1])
	p.MarkAlternativeServiceRecentlyBroken(other, keys[0])
	if p.WasAlternativeServiceRecentlyBroken(service, keys[2]) || !p.WasAlternativeServiceRecentlyBroken(service, keys[1]) || !p.WasAlternativeServiceRecentlyBroken(service, keys[0]) {
		t.Fatal("recently broken list did not evict the least recently used service")
	}
	p.ConfirmAlternativeService(service, keys[0])
	if p.WasAlternativeServiceRecentlyBroken(service, keys[0]) || !p.WasAlternativeServiceRecentlyBroken(other, keys[0]) {
		t.Fatal("confirmation cleared the wrong service")
	}
}
