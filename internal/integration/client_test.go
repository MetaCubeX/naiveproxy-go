package integration_test

import "github.com/metacubex/naiveproxy-go"

// Server is intentionally distinct from the TLS identity. Each test
// supplies the only permitted resolver and transport.
func proxyConfig(protocol string) naiveproxy.Config {
	return naiveproxy.Config{
		Protocol: protocol, Server: "origin.example", ServerName: "proxy.example",
		Username: "demo", Password: "pass",
	}
}
