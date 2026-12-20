# naiveproxy-go

A pure Go [NaiveProxy](https://github.com/klzgrad/naiveproxy) client for TCP
tunnels. It powers the `naive` outbound in [Mihomo](https://github.com/MetaCubeX/mihomo)
and can also be embedded in Go applications. The client runs in your process
and uses the resolver and dialer you supply.

| Proxy protocol | Connection to the proxy | Tunnel |
| --- | --- | --- |
| `https` (default) | TCP with TLS 1.2 or 1.3 | HTTP/2 or HTTP/1.1 CONNECT |
| `quic` | UDP with QUIC v1 and TLS 1.3 | HTTP/3 CONNECT |
| `http` | Cleartext TCP | HTTP/1.1 CONNECT |

All three carry TCP streams. QUIC requires UDP access to the proxy.
Use HTTPS or QUIC to protect proxy credentials and the CONNECT request.

## Use with Mihomo

Add a node under `proxies` and select it in a proxy group or routing rule.
Replace the address and credentials with those from your proxy operator.

```yaml
proxies:
  - name: Naive
    type: naive
    server: proxy.example
    port: 443
    username: "alice"
    password: "replace-me"
    protocol: https
```

To try it with a local SOCKS listener, start with the
[complete configuration](examples/mihomo.yaml). The [Mihomo guide](docs/mihomo.md)
covers routing, ECH, custom CAs and troubleshooting.

## Use from Go

The module requires Go 1.20 or later, uses only the standard library and
supports `CGO_ENABLED=0`.

```sh
go get github.com/metacubex/naiveproxy-go
```

Import `github.com/metacubex/naiveproxy-go` as `naiveproxy`. Create one client
per proxy and reuse it across concurrent calls. The
[`resolve` callback](docs/usage.md#send-a-request-through-the-proxy) returns
an IP address for the proxy. The proxy receives the destination name
`example.org` in the CONNECT request.

```go
client, err := naiveproxy.NewClient(naiveproxy.Config{
    Server:   "proxy.example",
    Port:     443,
    Username: "alice",
    Password: "replace-me",
    Dialer:   &net.Dialer{},
    Resolve:  resolve,
})
if err != nil {
    return err
}
defer client.Close()

conn, err := client.DialContext(ctx, "tcp", "example.org:443")
if err != nil {
    return err
}
defer conn.Close()
```

Use `conn` like any other `net.Conn`. The [Go guide](docs/usage.md) includes
a resolver, an HTTP client example and the full configuration reference.
The [package example](example_test.go) shows how to dial a fixed proxy IP
while verifying its DNS name.

## Compatibility and licensing

The client follows [NaiveProxy v154.0.8037.49-5](https://github.com/klzgrad/naiveproxy/tree/d04efe1ea4477c2db24a7d0e2f068b3bee931e45).
HTTPS and QUIC verify the proxy against the embedded Chrome Root Store by
default. Both support [Encrypted ClientHello](docs/protocols/tls.md#ech).

- [Architecture and protocol behavior](docs/architecture.md)
- [Contributing and testing](CONTRIBUTING.md)
- [License](LICENSE) and [third-party notices](licenses/README.md)
