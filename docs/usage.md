# Go client guide

[Home](../README.md) · [Mihomo configuration](mihomo.md) · [Package example](../example_test.go)

Use `naiveproxy-go` when your application needs a `net.Conn` to a TCP
destination through one NaiveProxy server. The application controls proxy
address resolution, dialing and optional ECH lookups. The client handles
the proxy handshake, authentication, padding and session reuse.

## Send a request through the proxy

Use Go 1.20 or later. In an empty directory, create a module and add the
client dependency. Skip `go mod init` if you already have a module.

```sh
go mod init example.org/naive-client
go get github.com/metacubex/naiveproxy-go
```

Save this program as `main.go`. It makes an HTTPS request through the proxy
on port 443. Adjust the proxy port if needed.

```go
package main

import (
    "context"
    "errors"
    "fmt"
    "log"
    "net"
    "net/http"
    "net/netip"
    "os"
    "time"

    "github.com/metacubex/naiveproxy-go"
)

func resolve(ctx context.Context, host string) (netip.Addr, error) {
    if addr, err := netip.ParseAddr(host); err == nil {
        return addr, nil
    }
    addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
    if err != nil {
        return netip.Addr{}, err
    }
    if len(addrs) == 0 {
        return netip.Addr{}, errors.New("no proxy address")
    }
    return addrs[0], nil
}

func run() error {
    client, err := naiveproxy.NewClient(naiveproxy.Config{
        Server:   os.Getenv("NAIVE_SERVER"),
        Port:     443,
        Username: os.Getenv("NAIVE_USERNAME"),
        Password: os.Getenv("NAIVE_PASSWORD"),
        Dialer:   &net.Dialer{},
        Resolve:  resolve,
    })
    if err != nil {
        return err
    }
    defer client.Close()

    transport := &http.Transport{DialContext: client.DialContext}
    defer transport.CloseIdleConnections()
    web := &http.Client{Transport: transport, Timeout: 30 * time.Second}
    resp, err := web.Get("https://example.org/")
    if err != nil {
        return err
    }
    defer resp.Body.Close()
    fmt.Println(resp.Status)
    return nil
}

func main() {
    if err := run(); err != nil {
        log.Fatal(err)
    }
}
```

Set the `NAIVE_SERVER` environment variable to the proxy hostname. If the
proxy requires authentication, also set `NAIVE_USERNAME` and `NAIVE_PASSWORD`.
Run the program to print the destination's HTTP status.

```sh
go run .
```

The application uses `net/http` to connect to `example.org` through the
tunnel. It verifies the destination certificate. `naiveproxy-go` verifies
the proxy certificate separately. Changing `Config.RootCAs` affects only
the proxy connection.

## Open a TCP tunnel

For other protocols, call `DialContext` directly. The example assumes a
long-lived `client` and a caller-supplied `ctx`.

```go
conn, err := client.DialContext(ctx, "tcp", net.JoinHostPort("example.org", "443"))
if err != nil {
    return err
}
defer conn.Close()
```

The stream is ready for your application protocol. If the destination
uses TLS, your application still needs to perform that handshake. Pass the
destination hostname to preserve proxy-side resolution. The client never
dials the destination directly, even if the proxy fails.

`DialContext` accepts `tcp`, `tcp4` and `tcp6`. The proxy address family
comes from `Resolve`. QUIC uses UDP between the client and proxy and still
returns a TCP byte stream. `RemoteAddr()` reports the configured proxy
address. Use `net.JoinHostPort` for IPv6 destinations.

## Configuration

Only **`Server`, `Port`, `Dialer` and `Resolve`** are required, even when
`Server` is an IP address. All other fields can be omitted. Set `Username`
and `Password` if your proxy requires authentication.

[NewClient](../client.go) validates the configuration and prepares the
certificate verifier locally. The first dial starts the network session.
Keep one client per proxy and reuse it across goroutines. Two clients for
the same address can use different credentials and trust roots.

| `naiveproxy.Config` field | Type | Default | Behavior |
| --- | --- | --- | --- |
| `Server` | `string` | **Required** | Proxy hostname or IP without scheme, brackets or port. |
| `Port` | `int` | **Required** | Proxy port from 1 to 65535. |
| `Protocol` | `string` | `"https"` | Also accepts `"quic"` and cleartext `"http"`. |
| `Username`, `Password` | `string` | Empty | Basic credentials without URL escaping. |
| `ServerName` | `string` | `Server` | Logical proxy host for TLS, certificate verification and preamble requests. |
| `Dialer` | `naiveproxy.Dialer` | **Required** | Opens a connection to the resolved proxy endpoint. |
| `Resolve` | Function | **Required** | Resolves `Server` to one `netip.Addr`. |
| `ResolveECH` | Function | `nil` | When set, requires [Encrypted ClientHello](#encrypted-clienthello). |
| `RootCAs` | `[]byte` | Chrome Root Store | PEM bundle that replaces the proxy trust roots. |
| `ExtraHeaders` | `string` | Empty | Extra headers for CONNECT, separated by `\r\n`. |
| `InsecureConcurrency` | `int` | `1` | Number of session partitions. |
| `IdleTimeout` | `time.Duration` | 10 min (5 on Android) | Inactivity limit for a tunnel. |
| `TunnelTimeout` | `time.Duration` | 30 min (10 on Android) | Rotation interval for HTTPS and QUIC partitions. |

Use ASCII hostnames, converting internationalized names to Punycode.
For a fixed proxy address, set `Server` to the IP and `ServerName` to the
certificate's DNS name. For QUIC over IPv6, use a DNS name as the logical
proxy host and return the IPv6 address from `Resolve`. See the
[fixed IP example](../example_test.go).

## Resolver and dialer

The client calls these functions during proxy connection setup.

```go
// Config.Resolve
func(ctx context.Context, host string) (netip.Addr, error)

// Config.Dialer.DialContext
func(ctx context.Context, network, address string) (net.Conn, error)
```

`Resolve` always receives `Server`, even for an IP literal. It returns one
address per attempt. The sample chooses the first result. You can apply
your own address selection, DNS caching and routing policy here.

The dialer receives a numeric IP and port in `host:port` form. A
`*net.Dialer` implements the interface. If you supply your own dialer,
observe the following requirements.

- Allow concurrent calls and respect each callback's context. Every
  successful dial must return a separate connection.
- For `https` and `http`, return a TCP stream that supports concurrent
  reads and writes. Closing the connection must unblock pending I/O.
- For `quic`, return a connected UDP socket. Each read or write transfers
  one datagram. The client may request another socket to the same address
  for [path validation](protocols/quic.md#local-port-migration).
- Call `client.Close()` outside resolver and dialer callbacks. Closing a
  client can wait for those callbacks to return.

Concurrent dials can share the same connection attempt. A slow TCP
attempt can also trigger a [backup attempt](protocols/naive.md#socket-pool).
Canceling one caller stops that caller's wait. Shared work can continue
for other callers until its own context is canceled.

## Trust roots and credentials

By default, HTTPS and QUIC use the embedded Chrome Root Store. The client
does not consult the OS trust store or download missing intermediates.
Configure the proxy to send the full intermediate chain.

For a private CA, read the PEM bundle in your application and assign the
bytes to `Config.RootCAs` before calling `NewClient`. A nil slice selects
the default store. A non-nil slice replaces the entire set of roots,
and an empty or unusable bundle fails validation. To rotate roots or
credentials, create a new client, route new work to it and close the old
client once its streams have drained.

Cleartext HTTP ignores `RootCAs` and exposes Basic credentials to anyone
who can observe the proxy connection. Reserve it for trusted environments.

## Encrypted ClientHello

Set `Config.ResolveECH` to supply a binary ECHConfigList for the proxy.
The callback has this signature.

```go
func(ctx context.Context, serverName string) ([]byte, error)
```

The name is `ServerName`, which defaults to `Server`. Return the complete
wire-format list, including its two-byte length prefix. If you keep a
Base64-encoded list, decode it once before creating the client. To look
up the list dynamically, use the HTTPS record for the proxy. Your
resolver controls caching and DNS privacy.

The callback runs during endpoint resolution. It must support concurrent
calls and cancellation. Reusing an existing session does not trigger a
lookup. Each new resolution can supply a fresh list.

Setting the callback selects strict ECH for HTTPS and QUIC. A lookup
error, an empty or unusable list, or failed negotiation prevents the
connection from carrying a tunnel. See [ECH negotiation and retry](protocols/tls.md#ech).
`NewClient` rejects this option with `Protocol: "http"`. With a nil
callback the client sends ECH GREASE, which leaves the proxy name visible.

## Deadlines and shutdown

A context deadline bounds a dial. After a successful return, canceling
that context has no effect on the tunnel. Use `SetDeadline`,
`SetReadDeadline` and `SetWriteDeadline` on the returned `net.Conn` for
I/O timeouts.

To finish writing while continuing to read, use the connection's
`CloseWrite` method.

```go
if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
    return err
}
```

Close each connection when finished. `client.Close()` cancels outstanding
dials and closes all sessions and tunnels. It is safe to call more than
once. Subsequent dials fail with `net.ErrClosed`.

`IdleTimeout` and `TunnelTimeout` must be whole seconds. The number of
seconds and `InsecureConcurrency` each accept 0 through 2147483647. Zero
selects the [default for that field](#configuration). A single partition
can carry multiple streams. Increasing the number of partitions weakens
traffic analysis protection.

Idle cleanup runs once a minute. The next dial using an expired partition
rotates it and leaves any active streams in place. Their idle limit drops
to one tenth of the configured value. A tunnel without a completed write
can expire on its first scan. See [idle cleanup](protocols/naive.md#idle-cleanup)
for the timing rules.
