# NaiveProxy in Mihomo

[Home](../README.md) · [Complete configuration](../examples/mihomo.yaml) · [Go client](usage.md)

Use the built-in `naive` outbound to send TCP connections through a
NaiveProxy server. Mihomo handles routing, proxy DNS and dialing. There is
no separate Naive process to start.

## First connection

1. Save [mihomo.yaml](../examples/mihomo.yaml) as `config.yaml` in a new
   directory. If you already have a configuration, copy just the node into
   your existing `proxies` list and reference its name in a group or rule.
2. Set `server` and `port` to the proxy endpoint. Enter the username and
   password as plain strings without URL escaping. Omit both fields if your
   server allows anonymous access.
3. Check the configuration, then start Mihomo.

```sh
mihomo -t -f ./config.yaml
mihomo -f ./config.yaml
```

The configuration check validates the settings locally. To test the
connection, leave Mihomo running and use the sample SOCKS listener from
another terminal.

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.org/
```

The `h` in `socks5h` passes the destination hostname to Mihomo. With the
sample's `MATCH` rule, the selected node handles the request. In your own
configuration, DNS settings and routing rules can affect which destination
Mihomo passes to the outbound.

## Choose a transport

Use `protocol: https` for a TLS connection over TCP. The client negotiates
HTTP/2 or HTTP/1.1 with the proxy. For HTTP/3, select `Naive-QUIC` in the
sample group or use `protocol: quic` on your node. The server must support
HTTP/3 and the route to its UDP port must be open. The client does not
switch automatically between QUIC and HTTPS.

Mihomo forwards TCP by default. To carry UDP packets over a CONNECT stream,
set `udp-over-tcp: true` on the outbound. The server must support UDP over
TCP (UoT). Mihomo's Naive inbound accepts both UoT versions automatically.
This works with all three transports, including QUIC.

For a local, trusted cleartext proxy, a minimal node looks like this.

```yaml
proxies:
  - name: Naive-Local
    type: naive
    protocol: http
    server: 127.0.0.1
    port: 8080
```

Cleartext HTTP exposes the destination, proxy credentials and any
unencrypted application data to observers between Mihomo and the proxy.

## Node options

| Field | Default | Meaning |
| --- | --- | --- |
| `name` | Required | Unique name used by rules and groups. |
| `type` | Required | Set to `naive`. |
| `server` | Required | Proxy hostname or IP address, without a scheme or port. |
| `port` | Required | Proxy port from 1 to 65535. |
| `protocol` | `https` | `https`, `quic` or `http`. |
| `udp-over-tcp` | `false` | Enable UDP forwarding over a Naive stream. |
| `udp-over-tcp-version` | `1` | Select UoT version `1` or `2`. |
| `username`, `password` | Empty | Proxy Basic authentication credentials. |
| `sni` | `server` | Logical proxy name for TLS, certificate verification and preamble requests. |
| `ca` | Chrome Root Store | PEM contents that replace the trusted roots for this node. |
| `ech-opts` | Disabled | [Require Encrypted ClientHello](#encrypted-clienthello) for HTTPS or QUIC. |
| `extra-headers` | Empty | Additional headers on the proxy CONNECT request. |
| `insecure-concurrency` | `1` | Number of independent session partitions used in round-robin order. |
| `idle-timeout` | `600`, Android `300` | Seconds of inactivity before a tunnel is eligible for cleanup. |
| `tunnel-timeout` | `1800`, Android `600` | Lifetime in seconds of an HTTPS or QUIC session partition. |

Mihomo's common outbound options, including `ip-version`, `interface-name`,
`routing-mark` and `dialer-proxy`, apply to the connection to the proxy.
When chaining a QUIC node, the preceding outbound must be able to reach
the proxy over UDP.

### Fixed IP and private CA

Set `server` to the address to dial and `sni` to the DNS name on the proxy
certificate. This also works when the server listens on IPv6. Supply an
ASCII hostname, using Punycode for internationalized names.

```yaml
proxies:
  - name: Naive-Fixed
    type: naive
    server: 192.0.2.10
    port: 443
    sni: proxy.example
    # ca: |
    #   -----BEGIN CERTIFICATE-----
    #   ...
    #   -----END CERTIFICATE-----
```

For a private CA, uncomment `ca` and paste the full PEM certificate,
including its boundary lines. You can put multiple certificates in the
same block. A filesystem path is invalid. An omitted or empty `ca` selects
the built-in Chrome Root Store. The server must send its intermediate
certificates. See [certificate verification](protocols/tls.md#certificate-verification)
for trust and caching details.

### Encrypted ClientHello

If the proxy supports ECH, add this block to the node.

```yaml
ech-opts:
  enable: true
  # query-server-name: records.example
  # config: "<base64-encoded ECHConfigList>"
```

- A nonempty `config` supplies a Base64-encoded ECHConfigList and takes
  precedence over DNS.
- Otherwise, Mihomo's proxy server resolver looks up the HTTPS record for
  `sni`, falling back to `server` when `sni` is absent. If `server` is an
  IP address, set `sni` to the proxy's DNS name.
- `query-server-name` changes only the name used for that record lookup.
  The dial address, inner server name and certificate name stay the same.
  The outer server name comes from the selected ECH configuration.

Enabling ECH requires successful negotiation. A missing or unusable list
or a failed negotiation stops the connection. HTTPS can retry once with
an authenticated replacement list. QUIC ends the failed session. Mihomo
rejects a node that enables ECH with `protocol: http`.

With ECH disabled, the client retains NaiveProxy's GREASE behavior. GREASE
leaves the server name visible. ECH protects the inner ClientHello, while
DNS privacy depends on your resolver configuration.

### Extra headers

Use a double-quoted YAML string so `\r\n` separates header lines.

```yaml
extra-headers: "X-Region: west\r\nX-Client: desktop"
```

These headers go to the proxy during CONNECT. Use `username` and `password`
for proxy authentication.

## Session reuse and timeouts

Each node owns its credentials, connections and session tickets, even when
two nodes use the same address. One partition can carry many simultaneous
tunnels over HTTP/2 or HTTP/3. Leave `insecure-concurrency` at `1` unless
you need separate sessions. Increasing it opens more sessions and weakens
protection against traffic analysis.

The concurrency and timeout fields accept integers from 0 to 2147483647.
Zero selects the platform default.

- `idle-timeout` measures inactivity in both directions. A scan runs once a
  minute, so a short timeout can take longer than its configured value.
- `tunnel-timeout` rotates a partition on the next dial that selects it
  after expiry. Active streams can continue. Their idle limit drops to a
  tenth of the usual value once the partition expires or rotates.

These settings do not set a deadline for a single dial. See
[connection cleanup](protocols/naive.md#idle-cleanup) for the first scan
and the handling of connections that have yet to transfer any data.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Unknown proxy type or `no_naive` error | Use a Mihomo build that includes the Naive outbound. Builds with the `no_naive` tag disable it. |
| Configuration passes but dialing fails | Check the proxy address, port, reachable transport and credentials. The `-t` command does not connect to the proxy. |
| HTTP 407 | Check the proxy credentials and any escaping introduced by YAML or a subscription generator. |
| Certificate verification fails | Check `sni`, the system clock, the intermediate chain and the complete PEM contents of `ca`. |
| ECH fails | Check the HTTPS record, any override of its lookup name and whether the server has rotated its keys. Refresh an outdated static list. |
| HTTPS works but QUIC times out | Check UDP reachability, support for HTTP/3 on that port and any preceding outbound in the route. |
| The proxy log shows GET or HEAD requests | These are [NaiveProxy preamble requests](protocols/naive.md#preamble-requests). They are part of session setup and reuse. |
