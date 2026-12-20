package http

import (
	"reflect"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func TestProxyALPNPerJobAndNetworkKey(t *testing.T) {
	proxy := testChain(base.SchemeHTTPS, 8443)
	session := NewNetworkSession(socket.PoolLimits{}, NetworkSessionContext{Runner: testutil.NewTaskRunner(), Chain: proxy})
	defer session.Close()
	key := base.CreateTransient()
	first := session.createProxyParams(endpoint, 0, key)
	origin := url.CheckedHTTPSOrigin("proxy.test", 8443)
	session.httpServerProperties.SetHTTP11Required(origin, key)
	fallback := session.createProxyParams(endpoint, 0, key)
	other := base.CreateTransient()
	separate := session.createProxyParams(endpoint, 0, other)
	for _, tc := range []struct {
		params httpProxySocketParams
		key    base.NetworkAnonymizationKey
		alpn   []string
	}{
		{first, key, []string{"h2", "http/1.1"}},
		{fallback, key, []string{"http/1.1"}},
		{separate, other, []string{"h2", "http/1.1"}},
	} {
		params := tc.params
		cfg := params.sslParams.SSLConfig
		if params.networkAnonymizationKey != tc.key || params.sslParams.NetworkAnonymizationKey != tc.key {
			t.Fatal("lost network key in proxy or nested TLS parameters")
		}
		if params.sslParams.HostAndPort != proxy.Last().HostPortPair() || params.endpoint != endpoint {
			t.Fatalf("proxy and tunnel endpoints: %v %v", params.sslParams.HostAndPort, params.endpoint)
		}
		if !reflect.DeepEqual(cfg.ALPNProtos, tc.alpn) {
			t.Errorf("got ALPN %v, want %v", cfg.ALPNProtos, tc.alpn)
		}
		if settings, ok := cfg.ApplicationSettings["h2"]; !ok || len(settings) != 0 {
			t.Errorf("missing HTTP/2 ALPS entry: %v", cfg.ApplicationSettings)
		}
	}
}
