package base

import "testing"

func TestProxyChainValueSemantics(t *testing.T) {
	server := NewProxyServer(SchemeHTTPS, HostPortPair{Host: "proxy.test", Port: 443})
	servers := []ProxyServer{server}
	chain := NewProxyChain(servers)
	servers[0] = ProxyServer{}
	if !chain.IsValid() || chain.Last() != server || chain != NewProxyChain([]ProxyServer{server}) {
		t.Fatal("chain retained its caller's storage")
	}
	if chain.Prefix(0) != DirectProxyChain() || chain.Prefix(1) != chain {
		t.Fatal("prefix includes a trailing server")
	}
	protected := ProxyChainForIPProtection([]ProxyServer{server})
	if !protected.Prefix(0).IsDirect() || protected.Prefix(0) == chain.Prefix(0) {
		t.Fatal("prefix lost the chain ID")
	}
	for _, bad := range [][]ProxyServer{nil, {{}}, {server, server}} {
		if NewProxyChain(bad).IsValid() || ProxyChainForIPProtection(bad).IsValid() {
			t.Fatal("accepted invalid chain")
		}
	}
}

func TestSingleQUICProxy(t *testing.T) {
	server := ProxySchemeHostAndPortToProxyServer(SchemeQUIC, "proxy.test")
	if !server.IsQUIC() || server.GetPort() != 443 {
		t.Fatalf("unexpected proxy %v", server)
	}
	plain := NewProxyChain([]ProxyServer{server})
	protected := ProxyChainForIPProtection([]ProxyServer{server})
	if !plain.IsValid() || !protected.IsValid() || plain == protected {
		t.Fatalf("plain=%v protected=%v", plain, protected)
	}
	// The default URI parser still requires an explicit opt-in. Naive
	// recognizes quic:// before calling ProxyURIToProxyServer.
	if ProxyURIToProxyServer("quic://proxy.test", SchemeInvalid).IsValid() {
		t.Fatal("accepted QUIC without opt-in")
	}
}
