# NaiveProxy requests and tunnels

[Architecture](../architecture.md) · [Mihomo options](../mihomo.md#node-options) · [Go configuration](../usage.md#configuration) · [Upstream client](https://github.com/klzgrad/naiveproxy/tree/d04efe1ea4477c2db24a7d0e2f068b3bee931e45/src/net/tools/naive)

A dial requests a single TCP stream. The client may first contact the
proxy's website, reuse another stream's transport or open a second socket.
These behaviors explain the extra requests and connections you may see
in server logs.

## Proxy identity

The client accepts unescaped credentials. [ProxyURI](../../internal/net/base/url_util_io.go)
escapes the username and password separately before combining them with
the logical proxy name and port. Commas, colons and `@` in a credential
therefore remain part of the value.

[Config.Parse](../../internal/net/tools/naive/naive_config.go) extracts
credentials and removes user information from the proxy URL.
[Session setup](../../internal/net/tools/naive/naive_proxy_bin.go) installs
the proxy delegate, TLS settings and QUIC origins, then seeds the
authentication cache. A QUIC proxy uses its HTTPS origin for authentication.

The [host callbacks](../../transport.go) keep the dial address separate
from the proxy identity. A fixed `Server` IP can therefore be used with a
DNS `ServerName` for certificate verification and preamble requests.

## Preamble requests

The [proxy](../../internal/net/tools/naive/naive_proxy.go) accepts one
`DialContext` request at a time. It selects a partition using the
connection ID modulo `InsecureConcurrency`. The 32-bit counter skips live
IDs when it wraps. The client allocates partitions in sequence on first
use and releases them in reverse order during shutdown.

Cleartext HTTP goes straight to CONNECT. On first use of an HTTPS or QUIC
partition, the [preamble getter](../../internal/net/tools/naive/preamble_getter.go)
requests the proxy home page. The next dial waits for this initial
request to finish. A failed preamble still allows the tunnel attempt.
Once the proxy submits CONNECT, it can accept the next dial while the
previous tunnel is still connecting.

| Negotiated protocol | First preamble request |
| --- | --- |
| HTTP/2 or HTTP/3 | GET for the proxy home page, without proxy credentials. |
| HTTP/1.1 over TLS | CONNECT for the synthetic destination `preamble:0`. |

The [User-Agent and Client Hints](../../internal/components/embedder_support/user_agent_utils.go)
match the upstream desktop Linux profile. The platform string is
`X11; Linux x86_64`. The request includes `sec-ch-ua`,
`sec-ch-ua-mobile` and `sec-ch-ua-platform`. The
[version generator](../../tools/upstream/generate/chromium.py) supplies
the brand and version. Other host architecture metadata stays local.

The client reads the first response to completion. It retains up to
64 KiB from the preceding chunk to find `link`, `script` and `img` tags
across chunk boundaries. After [resolving relative links](../../internal/url/gurl.go),
it keeps resources with the same normalized hostname and effective port,
preserves query strings, strips fragments and removes duplicates.

Later dials can revisit the home page or a randomly chosen resource.
Stylesheets and scripts use GET. Supported images use HEAD. The proxy
starts the revisit before CONNECT and lets it finish in the background.
For HTTP/1.1,
the timing of [TLS read-ahead](tls.md#read-ahead-and-reuse) can affect
whether a preamble connection is reusable.

## Socket pool

[Preamble requests](../../internal/net/tools/naive/preamble_getter_socket.go)
and CONNECT requests share a [socket pool](../../internal/net/http/client_socket_pool_manager.go).
The [group key](../../internal/net/socket/client_socket_pool.go) includes
the destination host, port and partition key. Preambles use the synthetic
host `preamble` and the low 16 bits of the resource index as the port.
The resource table retains the full index.

- **Queueing.** Preambles respect limits of 2048 sockets per proxy and
  2040 per group. CONNECT uses `LOAD_IGNORE_LIMITS` and takes the highest
  priority. The next completed job serves the current head of the queue,
  including on failure.
- **Backup attempts.** A [250 ms timer](../../internal/net/socket/transport_client_socket_pool_group.go)
  applies to the first regular job in an empty group. It stops when a
  transport connects. During resolution or when capacity is exhausted it
  restarts. Otherwise, if requests still need a socket, it starts one
  backup connection.
- **Cancellation.** A repeated preamble first releases or cancels the
  previous handle for that resource. If the pool has capacity, a job
  already in progress can serve a later request. A canceled caller might
  therefore see its dial return while the host is still connecting.
  When the group removes a [connect job](../../internal/net/socket/connect_job.go),
  it stops the timer and releases pending stream requests on the network
  sequence. A [late TCP result](../../internal/net/socket/transport_connect_job_io.go)
  closes its socket without calling back into the group.
- **Reuse.** The [idle pool](../../internal/net/socket/transport_client_socket_pool_idle.go)
  prefers the most recent usable connection in the group. It checks
  connectivity and pending data, including on late backup connections.
  Plain TCP sockets without an idle check are closed. NaiveProxy sets the
  used-socket idle limit to 60 seconds, independently of `IdleTimeout`.

## Authentication and padding

The [authentication controller](../../internal/net/http/http_auth_controller.go)
uses proxy Basic credentials. HTTP 407 invalidates matching credentials.
The client has no interactive authentication prompt. Extra headers apply
to proxy CONNECT requests.

The [delegate](../../internal/net/tools/naive/naive_proxy_delegate.go)
advertises padding preferences `1, 0`. It honors `padding-type-reply`
first. A legacy `padding` header alone selects variant 1. With neither
header the tunnel carries an unframed stream. Once the padding mode is
known, a multiplexed connection can support
[early writes](http.md#writing-before-the-connect-response).

The [padding socket](../../internal/net/tools/naive/naive_padding_socket.go)
and [framer](../../internal/net/tools/naive/naive_padding_framer.go) track
the first eight frames in each direction independently. Variant 1 uses
a two-byte big-endian payload length, a one-byte padding length, the
payload and zero padding. Payloads below 100 bytes get a higher padding
floor. For payloads over 200 and under 1024 bytes the write size limit
varies randomly from 100 to 200 bytes.

## Forwarding

The [application socket](../../internal/net/tools/naive/client_socket.go)
provides bounded queues and independent read and write deadlines. The
[relay](../../internal/net/tools/naive/naive_connection.go) processes up
to 64 KiB at a time. A short write advances the cursor within the current
frame. The relay finishes any remaining padded bytes before moving on.
Both directions run on the client's network queue. When a read or write
would block, the relay saves its position and returns. The application
or transport resumes that direction when the operation can progress.

When a read fails, the relay closes the source and lets a pending write
to the other endpoint finish before closing it. A failed transport write
closes both endpoints, even if the host accepted part of a frame. The
application counts the bytes it queued, and the relay never resends the
failed frame. The [I/O adapter](../../internal/net/tools/naive/naive_connection_io.go)
also handles half-closes and lets the application drain a completed HTTP
response if the server has already stopped accepting uploads.

After draining a chunk, the relay yields if it has
processed more than 32 KiB or spent over 20 ms. Backpressure can combine
application writes. A write boundary does not imply a packet boundary.

## Idle cleanup

The [cleanup task](../../internal/net/tools/naive/naive_proxy.go) runs
once a minute. It uses the later of the last writes in the two directions.
[TimeTicksNow](../../internal/base/time.go) samples the monotonic clock at
microsecond precision. A tunnel expires only when its inactivity exceeds
the limit. Use socket deadlines for time-sensitive I/O.

| Event | Effect |
| --- | --- |
| The partition reaches its lifetime | Existing tunnels remain open. Once expired, their idle limit falls to one tenth of the configured value. |
| The next dial selects an expired partition | The proxy assigns a new network key, releases the old preamble handles and starts a fresh preamble. |
| The periodic scan runs | Idle tunnels can close. The pool also clears idle sockets and HTTP/2 sessions without active streams. QUIC has separate transport timers. |

Before the first write, the upstream timestamp is the zero point of the
system monotonic clock. A silent connection, including one waiting for
CONNECT, can therefore expire on the first scan. The client maps that
zero point using the [Linux monotonic clock](../../internal/base/time_ticks_linux.go)
or [Windows performance counter](../../internal/base/time_ticks_windows.go).
On a recently booted system the first scan may keep the tunnel alive.
[Other platforms](../../internal/base/time_ticks_other.go) and failed clock
queries use a zero Go timestamp, so the first scan expires a silent tunnel.

See [dial scheduling tests](../../internal/net/tools/naive/schedule_reference_test.go)
and [relay tests](../../internal/net/tools/naive/relay_reference_test.go)
for the upstream comparisons.
