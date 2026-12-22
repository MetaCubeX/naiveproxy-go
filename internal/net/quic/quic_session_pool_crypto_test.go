package quic

import (
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func TestCryptoConfigHandles(t *testing.T) {
	pool := testSessionPool(t)
	key := testSessionAliasKey(443).SessionKey
	firstKey := newQuicCryptoClientConfigKey(key)
	first := pool.createCryptoConfigHandle(firstKey)
	alternate := NewSessionKey(base.HostPortPair{Host: "other.test", Port: 8443}, key.ProxyChain, key.NetworkAnonymizationKey, true)
	second := pool.createCryptoConfigHandle(newQuicCryptoClientConfigKey(alternate))
	if first.owner != second.owner || first.owner.numRefs != 2 {
		t.Fatal("server ID must not partition the crypto configuration")
	}
	other := NewSessionKey(base.HostPortPair{Host: "proxy.example", Port: 443}, base.DirectProxyChain(), key.NetworkAnonymizationKey, true)
	anotherChain := pool.createCryptoConfigHandle(newQuicCryptoClientConfigKey(other))
	if anotherChain.owner == first.owner {
		t.Fatal("configuration reused across proxy chains")
	}
	a := first.getConfig()
	b := second.getConfig()
	if a != b || a.ProofVerifier == nil || a.TLS == nil || a.SessionCache == nil {
		t.Fatal("servers in one partition should share SSL_CTX and the ticket cache")
	}
	c := anotherChain.getConfig()
	if c.TLS == a.TLS || c.SessionCache == a.SessionCache || c.ProofVerifier == a.ProofVerifier {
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

type groupConfigService struct {
	ssl.ConfigService
	empty bool
}

func (s *groupConfigService) GetSSLContextConfig() ssl.ContextConfig {
	if s.empty {
		return ssl.ContextConfig{}
	}
	return s.ConfigService.GetSSLContextConfig()
}

func TestCryptoConfigGroupSnapshot(t *testing.T) {
	pool := testSessionPool(t)
	service := &groupConfigService{ConfigService: pool.sslConfigService}
	pool.sslConfigService = service
	key := newQuicCryptoClientConfigKey(testSessionAliasKey(443).SessionKey)
	first := pool.createCryptoConfigHandle(key)
	first.release()

	service.empty = true
	cached := pool.createCryptoConfigHandle(key)
	defer cached.release()
	if cfg := cached.getConfig(); len(cfg.PreferredGroups) == 0 || len(cfg.ClientKeyShares) == 0 {
		t.Fatal("a reused QUIC partition lost its group preferences")
	}
	key.networkAnonymizationKey = base.CreateTransient()
	fresh := pool.createCryptoConfigHandle(key)
	defer fresh.release()
	if cfg := fresh.getConfig(); len(cfg.PreferredGroups) != 0 || len(cfg.ClientKeyShares) != 0 {
		t.Fatal("a new QUIC partition reused stale group preferences")
	}
}

func TestCryptoConfigOriginSnapshot(t *testing.T) {
	proxy := url.NewSchemeHostPort("https", "proxy.example", 443)
	alias := url.NewSchemeHostPort("https", "other.test", 8443)
	earlier := url.NewSchemeHostPort("https", "first.example", 443)
	params := NewParams()
	params.OriginsToForceQUICOn.Insert(proxy)
	params.OriginsToForceQUICOn.Insert(earlier)
	params.OriginsToForceQUICOn.Insert(proxy)
	p := NewSessionPool(testutil.NewTaskRunner(), ssl.NewNaiveConfigService(), nil, nil, serverproperties.NewServerProperties(), params)
	defer p.Runner.Close()
	defer p.Close()
	params.OriginsToForceQUICOn[1] = alias
	params.AdditionalProxyPacketLength = 0
	if p.params.AdditionalProxyPacketLength != 100 {
		t.Fatal("pool did not copy the packet size allowance")
	}
	if got := p.params.OriginsToForceQUICOn; len(got) != 2 || got[0] != earlier || got[1] != proxy {
		t.Fatalf("pool did not copy the QUIC parameters: %v", p.params.OriginsToForceQUICOn)
	}
}

func TestHostsFromSchemeHostPorts(t *testing.T) {
	origins := []url.SchemeHostPort{
		url.NewSchemeHostPort("https", "proxy.example", 443),
		url.NewSchemeHostPort("https", "proxy.example", 8443),
		url.NewSchemeHostPort("https", "other.test", 443),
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
