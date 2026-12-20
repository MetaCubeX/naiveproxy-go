package http3

import (
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func TestCryptoConfigHandles(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(443).SessionKey
	firstKey := newQuicCryptoClientConfigKey(key)
	first := pool.createCryptoConfigHandle(firstKey)
	alternate := quic.NewSessionKey(base.HostPortPair{Host: "other.test", Port: 8443}, key.ProxyChain, key.NetworkAnonymizationKey)
	second := pool.createCryptoConfigHandle(newQuicCryptoClientConfigKey(alternate))
	if first.owner != second.owner || first.owner.numRefs != 2 {
		t.Fatal("server ID must not partition the crypto configuration")
	}
	other := quic.NewSessionKey(base.HostPortPair{Host: "proxy.example", Port: 443}, base.DirectProxyChain(), key.NetworkAnonymizationKey)
	anotherChain := pool.createCryptoConfigHandle(newQuicCryptoClientConfigKey(other))
	if anotherChain.owner == first.owner {
		t.Fatal("configuration reused across proxy chains")
	}
	a := first.getConfig().ForServer("proxy.test", 443)
	b := second.getConfig().ForServer("other.test", 8443)
	if a == b || a.ServerID == b.ServerID || a.TLS != b.TLS || a.SessionCache != b.SessionCache {
		t.Fatal("servers in one partition should share SSL_CTX and the ticket cache")
	}
	if len(a.PreferredGroups) == 0 || len(b.PreferredGroups) == 0 || &a.PreferredGroups[0] == &b.PreferredGroups[0] {
		t.Fatal("server-specific configuration shares mutable group preferences")
	}
	c := anotherChain.getConfig().ForServer("proxy.test", 443)
	if c.TLS == a.TLS || c.SessionCache == a.SessionCache {
		t.Fatal("another proxy chain reused SSL_CTX or the ticket cache")
	}
	original := first.getConfig()
	first.release()
	if pool.recentCryptoConfigMap.Peek(firstKey) != nil || second.owner.numRefs != 1 {
		t.Fatal("moved a referenced configuration")
	}
	second.release()
	if pool.activeCryptoConfigMap[firstKey] != nil || pool.recentCryptoConfigMap.Peek(firstKey) == nil {
		t.Fatal("did not retain unused configuration")
	}
	again := pool.createCryptoConfigHandle(firstKey)
	if again.getConfig() != original || pool.recentCryptoConfigMap.Peek(firstKey) != nil {
		t.Fatal("promotion did not preserve the crypto configuration")
	}
	again.release()
	for i := 0; i < 100; i++ {
		k := firstKey
		k.networkAnonymizationKey = base.CreateTransient()
		h := pool.createCryptoConfigHandle(k)
		if h.getConfig() == original {
			t.Fatal("ticket cache reused under another network key")
		}
		h.release()
	}
	if pool.recentCryptoConfigMap.Size() != 100 || pool.recentCryptoConfigMap.Peek(firstKey) != nil || len(pool.activeCryptoConfigMap) != 1 {
		t.Fatal("wrong inactive capacity or evicted active configuration")
	}
	again = pool.createCryptoConfigHandle(firstKey)
	if again.getConfig() == original {
		t.Fatal("evicted configuration still reachable")
	}
	again.release()
	anotherChain.release()
}

func TestCryptoConfigOriginSnapshot(t *testing.T) {
	proxy := url.CheckedHTTPSOrigin("proxy.example", 443)
	alias := url.CheckedHTTPSOrigin("other.test", 8443)
	earlier := url.CheckedHTTPSOrigin("first.example", 443)
	origins := map[url.SchemeHostPort]struct{}{proxy: {}, earlier: {}}
	p := NewSessionPool(testutil.NewTaskRunner(), socket.Network{}, ssl.NewClientContext(ssl.NewNaiveConfigService(), nil), serverproperties.NewServerProperties(), origins)
	defer p.Runner.Close()
	defer p.Close()
	delete(origins, proxy)
	origins[alias] = struct{}{}
	if got := p.originsToForceQUICOn; len(got) != 2 || got[0] != earlier || got[1] != proxy {
		t.Fatalf("pool did not copy the QUIC parameters: %v", p.originsToForceQUICOn)
	}
}

func TestHostsFromSchemeHostPorts(t *testing.T) {
	origins := []url.SchemeHostPort{
		url.CheckedHTTPSOrigin("proxy.example", 443),
		url.CheckedHTTPSOrigin("proxy.example", 8443),
		url.CheckedHTTPSOrigin("other.test", 443),
	}
	hosts := hostsFromSchemeHostPorts(origins)
	origins = origins[:2]
	if _, ok := hosts["proxy.example"]; !ok || len(hosts) != 2 {
		t.Fatalf("hosts by name: %v", hosts)
	}
	if _, ok := hosts["other.test"]; !ok {
		t.Fatalf("host set changed with origins: %v", hosts)
	}
	delete(hosts, "proxy.example")
	if next := hostsFromSchemeHostPorts(origins); len(next) != 1 {
		t.Fatalf("deduplication changed the pool: %v", next)
	}
	if _, ok := hostsFromSchemeHostPorts(nil)[""]; ok {
		t.Fatal("empty origin set allowed all hosts")
	}
}
