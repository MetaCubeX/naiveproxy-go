# HTTP tunnels

[Architecture](../architecture.md) · [NaiveProxy requests](naive.md) · [Upstream HTTP client](https://github.com/klzgrad/naiveproxy/tree/d04efe1ea4477c2db24a7d0e2f068b3bee931e45/src/net/http)

The proxy protocol determines which connection can carry a tunnel. Plain
HTTP uses HTTP/1.1. HTTPS negotiates HTTP/2 or HTTP/1.1 over TLS. QUIC
uses HTTP/3. HTTP/2 and HTTP/3 can carry many tunnels over one connection.

## Connection setup and timeouts

The [connect job](../../internal/net/http/http_proxy_connect_job.go) looks
for a reusable session before starting a transport. Preambles can wait in
the [socket pool](naive.md#socket-pool) before a network timer starts.
Regular CONNECT requests bypass the pool's capacity limit but count
toward its total.

| Phase | Android and iOS | Other platforms |
| --- | --- | --- |
| Reach the proxy over TCP | 10 seconds including TLS and retries | 4 minutes for resolution and TCP setup, then 30 seconds per TLS handshake |
| HTTP or HTTPS CONNECT | 10 seconds after obtaining the connection or session | 30 seconds after obtaining the connection or session |
| HTTP/3 CONNECT | 10 seconds including the QUIC session request | 30 seconds including the QUIC session request |

The [connect job](../../internal/net/socket/connect_job.go) arms a timer
on the network sequence for each timed phase. If it fires, the job reports
the timeout and cancels the host operation. The client closes any socket
that arrives after the timeout.

A caller can use a shorter [dial deadline](../usage.md#deadlines-and-shutdown).
These limits are independent of the `tunnel-timeout` setting, which controls
partition rotation. The [idle scan](naive.md#idle-cleanup) can also close a
pending CONNECT.

HTTP/2 and HTTP/3 use the default request priority for CONNECT. For HTTP/3,
the [connect job](../../internal/net/http/http_proxy_connect_job.go) converts
that priority to urgency 3 and enables incremental delivery. Before sending
HEADERS, the [QUIC proxy socket](../../internal/net/http/quic_proxy_client_socket.go)
sets urgency 0 for the home page and CSS, 2 for JavaScript and 3 for
other preamble paths.

Once a stream is available, the client [builds the headers](../../internal/net/http/proxy_client_socket.go).
If the stream is available immediately, the client submits HEADERS before
starting the next preamble. Otherwise, queueing the request lets the next
preamble start.

The three socket implementations pass the same proxy chain and index to
the delegate for outgoing and incoming headers. Multiplexed preambles
also carry a resource index and use the final proxy's origin. The public
API configures one proxy per client.

## Proxy authentication

Supplying a username or password seeds the [authentication cache](../../internal/net/http/http_auth_cache.go)
with [Basic credentials](../../internal/net/base/auth.go), an empty realm
and path `/`. The lookup uses the proxy scheme, host and port. A QUIC proxy
uses its HTTPS origin. Changing network partitions preserves these entries.

On HTTP 407 the [controller](../../internal/net/http/http_auth_controller.go)
removes an entry only if it still matches the credentials sent. A late
response cannot remove newer credentials. The [handler registry](../../internal/net/http/http_auth_handler_factory.go)
includes Basic, Digest and NTLM for challenge selection. The client retains
the chosen challenge but has no interactive credential exchange. Configure
Basic authentication on the proxy.

## Writing before the CONNECT response

Once the client knows the padding mode, NaiveProxy fast open can let a
caller write while the response is pending. This is separate from TCP
Fast Open.

- [HTTP/2](../../internal/net/http/spdy_proxy_client_socket.go) can return
  the stream from `OnHeadersSent`. The proxy socket is the delegate of
  [SpdyStream](../../internal/net/http/spdy_stream.go). It owns the CONNECT
  state and DATA queue. The stream enters the open state when the session
  completes the request HEADERS write. A final response received while
  the stream is still idle causes an HTTP/2 protocol error. Once open,
  the socket validates the reply before exposing DATA to a pending read.
- [HTTP/3](../../internal/net/http/quic_proxy_client_socket.go) calls
  `ReadInitialHeaders` once. If the reply is ready, the socket validates
  it immediately. Only a pending read allows an early return. Its callback
  resumes the same CONNECT state machine.
- HTTP/1.1 always waits for the response.

A read can start before the response arrives. The HTTP/2 DATA delegate
or HTTP/3 stream handle keeps the buffer until the read completes.
Successful CONNECT headers leave that read pending until DATA or EOF.
A refused CONNECT releases the buffer and reports the error to the read
callback before the relay can disconnect. The refusal body stays out of
the tunnel.

Later operations can report `ERR_SOCKET_NOT_CONNECTED`. The Go error chain
retains the underlying failure where available. If an HTTP/2 stream closes
before headers arrive, a socket already returned to the caller can report EOF.

## HTTP/1.1

The [proxy socket](../../internal/net/http/http_proxy_client_socket.go)
sends CONNECT and the [stream parser](../../internal/net/http/http_stream_parser.go)
reads one response header block at a time. A tunnel requires status 200
with no bytes remaining in the parser. A server that sends tunnel data
in the same read as the response headers can cause
`ERR_TUNNEL_CONNECTION_FAILED`. An interim 1xx response also fails CONNECT.

| Condition | Result |
| --- | --- |
| Header terminator still missing at 256 KiB | `ERR_RESPONSE_HEADERS_TOO_BIG` |
| New connection closes before any response | `ERR_EMPTY_RESPONSE` |
| Reused connection closes before any response | `ERR_CONNECTION_CLOSED` |
| Connection closes partway through headers | `ERR_RESPONSE_HEADERS_TRUNCATED` |

The header buffer starts at 4 KiB. If a Go read returns bytes and an
error together, the [host socket](../../internal/net/base/stream_socket_io.go)
delivers the bytes first. The next nonempty read receives the error,
even when the parser has handed the connection to the tunnel.

For an HTTPS connection negotiated down to HTTP/1.1, a preamble is a
regular CONNECT to `preamble:0`. Even when the request includes `fastopen`,
the socket waits for the response. The pool checks for pending input before
reuse. [TLS read-ahead](tls.md#read-ahead-and-reuse) can affect this check.

## HTTP/2

### Settings and streams

The [connection job](../../internal/net/http/http_proxy_connect_job.go)
checks for a reusable session before opening a TCP connection and again
before requesting a stream. If another dial established a session during
the TLS handshake, the job closes its redundant socket without sending
an HTTP/2 preface. A new [session](../../internal/net/http/spdy_session.go)
queues the preface write before the first read. It assigns stream IDs
and runs [HPACK](../../internal/quiche/http2/hpack) when HEADERS leaves
the write queue.

The [ALPS decoder](../../internal/net/spdy/alps_decoder.go) validates TLS
application settings before handing over the session. It applies SETTINGS
in order and keeps the first ACCEPT_CH entry for each canonically serialized
origin. A decoding failure ends the session with `ERR_HTTP2_PROTOCOL_ERROR`.

[Naive](../../internal/net/tools/naive/naive_proxy_bin.go) sets the session
and stream receive windows. The [network session](../../internal/net/http/http_network_session.go)
fills in the remaining settings before constructing the pool.

| [Initial setting](../../internal/net/http/http_network_session.go) | Value |
| --- | --- |
| Server push | Disabled |
| HPACK dynamic table | 64 KiB |
| Header list | 256 KiB |
| Concurrent request streams | 100 before peer SETTINGS, then the peer limit capped at 256 |
| Connection and stream receive windows | 128 MiB and 64 MiB, with buffers allocated as data arrives |

If the peer lowers its stream limit, queued requests recheck capacity in
priority order when a stream is released. A request that still needs to
wait remains queued for the next round. Assigning the [last stream ID](../../internal/net/http/spdy_write_queue_test.go)
stops new streams immediately, even for a request already told that a
slot was available.

### Data and liveness

The [read loop](../../internal/net/http/spdy_session_io.go) offers TLS
an 8 KiB buffer. TLS delivers data before any terminal error. The loop yields
before another read once a batch exceeds 32 KiB or 20 ms. The
[boundary tests](../../internal/net/http/spdy_read_loop_test.go) cover
equality. Outgoing DATA payloads fit within 16 KiB minus the nine-byte
frame header and obey both send windows. Consuming or discarding received
bytes restores flow-control credit.

After more than ten seconds without a read, creating HEADERS or nonempty
DATA can trigger a [PING](../../internal/net/http/spdy_session_frames.go).
Additional input can postpone the check for an outstanding PING. The
session fails with `ERR_HTTP2_PING_FAILED` if the last read is over ten
seconds old or no new input has arrived since the preceding check.

The [write queue](../../internal/net/http/spdy_write_queue.go) counts
limited control frames. If the count already exceeds 10,000 at enqueue
time, it schedules draining after the active frame callback returns.
When a stream closes, the queue removes its pending writes before releasing
their buffers. Returning flow control credit can immediately enqueue a write
for another stream.

### EOF, resets and fallback

- Preambles send END_STREAM with HEADERS. Their local write side is closed,
  so the stream cannot return to the idle pool. A CONNECT stream finishes any
  pending DATA write before sending its own END_STREAM.
- A reset before response headers reports its cause to a pending dial.
  With fast open, a pending write on a delivered socket receives
  `ERR_CONNECTION_CLOSED`. Closing the socket locally cancels pending work.
- An established stream delivers queued data before EOF. Pending writes
  fail with `ERR_CONNECTION_CLOSED` and later writes with
  `ERR_SOCKET_NOT_CONNECTED`. The cause can include a reset or
  `io.ErrClosedPipe`.
- With fast open, even DATA already buffered when `OnHeadersSent` runs
  waits for `OnHeadersReceived`. One read can combine several DATA frames.
  After the last frame of a write, `OnDataSent` posts the write callback
  so the session can finish handling that frame first.
- When the peer sends END_STREAM, the [HTTP/2 socket](../../internal/net/http/spdy_proxy_client_socket.go)
  completes a pending read after the last buffered byte. If a local
  `CloseWrite` is in progress, the [relay](../../internal/net/tools/naive/naive_connection_io.go)
  waits for its result before returning EOF to the application.
- [Idle session cleanup](../../internal/net/http/spdy_session_pool.go)
  skips draining sessions and those with active or newly created streams.
  Requests still waiting for stream slots do not keep a session active.

On `HTTP_1_1_REQUIRED`, the [server properties cache](../../internal/net/http/serverproperties/http_server_properties.go)
records the HTTPS origin and partition. Future handshakes there advertise
only `http/1.1`. Each client holds up to 100 entries in least-recently-used
order. An unbracketed IPv6 literal that cannot form a valid origin closes
the current session without recording the fallback.

The client validates [ALTSVC frames](../../internal/quiche/http2/spdy_alt_svc_wire_format.go).
It has no direct origin requests that could use the browser's alternative
service cache. The configured proxy stays in control of the tunnel route.

## HTTP/3

### Session and settings

The [direct job](../../internal/net/quic/quic_session_pool_direct_job.go)
resolves the proxy. The [attempt](../../internal/net/quic/quic_session_attempt.go)
checks recent QUIC failures and asks the pool to open a UDP socket.
Reading starts before the handshake. A successful attempt makes the
session available to other requests. See [QUIC session setup](quic.md#session-setup).

The [HTTP/3 session](../../internal/net/quic/quic_chromium_client_session.go)
uses [QUICHE](../../internal/quiche/quic/core/quic_spdy_session.go)
to open the control stream, QPACK decoder stream and QPACK encoder stream
with IDs 2, 6 and 10. [QPACK](../../internal/quiche/quic/core/qpack)
instructions and request HEADERS can share a flush.

Application settings can come from a resumption ticket, TLS ALPS or the
control stream. ALPS must end on a complete frame boundary. Only a valid
control-stream SETTINGS frame sets `SettingsReceived`. The [client session](../../internal/quiche/quic/core/quic_spdy_client_session_base.go)
supplies the serialized settings to the TLS handshaker for future tickets.
If the peer lowers a previously applied QPACK capacity, header list limit
or blocked-stream limit, the error distinguishes rejected early data from
a resumption settings mismatch.

The client advertises RFC H3_DATAGRAM and ignores datagrams when the
extension is unnegotiated. When negotiated, the quarter stream ID locates
the active request. The public CONNECT API remains a byte stream. It
provides neither a datagram API nor WebTransport.

### Stream processing

The [HTTP/3 session](../../internal/quiche/quic/core/quic_spdy_session.go)
waits for a complete unidirectional stream type before activating the
control or QPACK receiver. The [QUIC session](../../internal/quiche/quic/core/quic_session.go)
removes the pending entry before letting the decoder consume buffered
data. Unknown types trigger STOP_SENDING. A duplicate control or QPACK
stream closes the connection.

[FIN timing](../../internal/net/quic/http3_interop_test.go) matters. A
FIN that arrives before classification retains its receive offset. The
control stream still processes SETTINGS in that frame and occupies its
slot. A later FIN on an active static stream closes the connection with
`QUIC_INVALID_STREAM_ID`.

The [QPACK decoder](../../internal/quiche/quic/core/qpack/qpack_progressive_decoder.go)
pauses when a header block needs dynamic table entries that have yet to
arrive. It resumes after insertion, checks instruction boundaries and
insert counts, and queues any required acknowledgment before delivering
headers. The 256 KiB response header list limit includes 32 bytes of
overhead per field.

For a nonempty write, the [request stream](../../internal/quiche/quic/core/quic_spdy_stream.go)
declares the full DATA length and submits the header and body as two
writes inside one packet flush scope. A write can span several datagrams.
Once the stream has handed off all its buffered data, the [handle](../../internal/net/quic/quic_chromium_client_stream.go)
can complete the write without waiting for an ACK. The request stream
keeps track of frame headers so acknowledgments and retransmissions
count only payload bytes for the application. Application deadlines
apply at the [relay](../../internal/net/tools/naive/client_socket.go).

### Responses and half-closes

The [proxy socket](../../internal/net/http/quic_proxy_client_socket.go)
issues a single initial header read. A 103 Early Hints response completes
it immediately. A subsequent final status cannot replace that result.
The [request stream](../../internal/net/quic/quic_chromium_client_stream.go)
delivers other header, body, trailer and close notifications in posting
order after its synchronous read loop yields.

- A completed preamble can remain reusable at EOF because the proxy handle
  does not call `OnFinRead`. A response with unconsumed trailers can leave
  a later read waiting for a deadline or closure, even after FIN.
- RESET_STREAM closes the receive side. Before FIN, each reset notifies
  QPACK of cancellation before the transport checks the final offset.
  The decoder discards unread data. New body reads return EOF. A pending
  read may wait until STOP_SENDING closes the other direction. The handle
  posts close callbacks in header, body and write order. Disconnecting
  in one callback cancels the remaining ones.
- STOP_SENDING on its own closes the write side while the body remains
  readable. A still-attached [handle](../../internal/net/quic/quic_chromium_client_stream.go)
  with no backlog can complete a later write without sending new data.
  A buffered write can remain pending until the handle closes.
- A remote reset and a local disconnect check FIN independently. Both can
  send QPACK cancellation before FIN. Multiple header validation errors
  can also request cancellation, but the transport sends only the first
  reset.
- When the transport closes, a still-attached stream reports
  `ERR_CONNECTION_CLOSED` if both directions sent FIN without errors.
  Other cases report `ERR_QUIC_PROTOCOL_ERROR`. A detached handle retains
  its earlier error.

## GOAWAY

Both multiplexed protocols stop opening new streams on a retiring session.
They interpret the identifier differently.

| Protocol | Identifier | Effect |
| --- | --- | --- |
| HTTP/2 | Last accepted stream | A clean GOAWAY rejects queued, newly created and higher-numbered streams with `ERR_HTTP2_SERVER_REFUSED_STREAM`. New requests on the session receive `ERR_FAILED` while earlier streams remain and `ERR_CONNECTION_CLOSED` once draining. |
| HTTP/3 | First rejected request | Assigned IDs at or above the boundary receive `ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED`. New requests on that handle fail with `ERR_CONNECTION_CLOSED`. Requests already waiting for `MAX_STREAMS` without an ID can wait for cancellation or closure. |

The [HTTP/3 session](../../internal/quiche/quic/core/quic_spdy_session.go)
records the first rejected ID before the
[client session](../../internal/net/quic/quic_chromium_client_session.go)
notifies the pool. An ID of zero rejects every request stream. A later
GOAWAY may repeat or lower the boundary. Raising it closes the connection.

A GOAWAY in the [same packet](../../internal/net/quic/http3_interop_test.go)
as a 200 response can reject the stream before the response is delivered.
Streams below the boundary keep the 200. A stream assigned an ID just
before its HTTP/3 handle attaches also checks the recorded boundary.

Rejection detaches the handle and wakes waiters. The transport can still
hold queued bytes and a blocked header decoder. A late table insertion may
trigger an acknowledgment and a later reset can trigger cancellation.
[Detached handles](../../internal/net/quic/quic_chromium_client_stream_test.go)
no longer receive headers, body or trailer callbacks.

See the [HTTP/2 tests](../../internal/net/http), [HTTP/3 tests](../../internal/net/quic)
and [HTTP/1.1 fallback test](../../internal/integration/http11_test.go).
