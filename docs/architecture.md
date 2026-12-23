# How the client works

[Home](../README.md) · [Mihomo guide](mihomo.md) · [Go guide](usage.md)

One [Client](../client.go) represents one proxy. It receives the destination
from a Go caller or the Mihomo outbound and returns a TCP stream. The host
owns routing and name resolution. The library owns the connection to the
proxy, including its protocol state, authentication and trust policy.

## From a dial to a stream

1. **Configure the proxy.** `NewClient` turns the settings into a
   [proxy URI](../internal/net/base/url_util_io.go) and passes the options to
   [NaiveConfig](../internal/net/tools/naive/naive_config.go). The first dial
   creates the [network session](../internal/net/tools/naive/naive_proxy_bin.go),
   proxy delegate and authentication cache.
2. **Select a partition.** The [proxy](../internal/net/tools/naive/naive_proxy.go)
   assigns successive dials to session partitions in round-robin order.
   An HTTPS or QUIC partition sends a [preamble](protocols/naive.md#preamble-requests)
   when first used and after rotation.
3. **Find a connection.** The [socket pool](../internal/net/socket/transport_client_socket_pool.go)
   groups requests by destination and partition. The [proxy connect job](../internal/net/http/http_proxy_connect_job.go)
   can reuse a multiplexed session to open another stream.
4. **Reach the proxy.** For a new connection, the [TCP job](../internal/net/socket/transport_connect_job.go)
   or [QUIC job](../internal/net/quic/quic_session_pool_direct_job.go)
   asks the [host](../transport.go) for one proxy endpoint. It contains an IP
   address, port and optional [ECH configuration](protocols/tls.md#ech).
   The [TCP](../internal/net/socket/transport_connect_job_io.go) and
   [QUIC](../internal/net/quic/quic_session_pool_io.go) workers use the same
   [socket factory](../internal/net/socket/client_socket_factory_io.go) to dial
   that endpoint and return the result to the client's network sequence.
5. **Set up the tunnel.** The [delegate](../internal/net/tools/naive/naive_proxy_delegate.go)
   supplies request headers and records the negotiated padding. The
   [relay](../internal/net/tools/naive/naive_connection.go) moves bytes
   between the application and the proxy stream, tracking backpressure,
   half-closes and activity independently in both directions.

The first dial can therefore involve more work than subsequent dials.
Several dials can share a TLS or QUIC connection, and a single dial may
trigger more than one host socket operation.

## What gets shared

| Lifetime | State |
| --- | --- |
| Process | Read-only protocol tables, embedded Chrome roots, policy data and compression dictionaries. |
| Client | Network task queue, proxy credentials, authentication cache, verifier, padding negotiation, preamble headers, socket pools, network session and cleanup task. |
| Partition | Transient network key, preamble resources, reusable HTTP/2 and HTTP/3 sessions, QUIC tickets and network statistics. |
| Tunnel | Destination, deadlines, queues, padding frames and activity times. |

Two clients keep their connections and tickets separate, even when their
proxy address and credentials match. In Mihomo, each Naive node owns a
client. Closing one node leaves the others running.

[Network partitions](../internal/net/base/network_anonymization_key.go)
separate session reuse within a client. Rotation gives the partition a
new key. Existing streams can finish on their original connections.

- The [authentication cache](../internal/net/http/http_auth_cache.go) and
  proxy padding negotiation survive rotation.
- The [TLS session cache](../internal/net/ssl/ssl_client_session_cache.go)
  and [HTTP/1.1 fallback records](../internal/net/http/serverproperties/http_server_properties.go)
  share capacity across a client. Both include the partition key in lookups.
- The [QUIC pool](../internal/net/quic/quic_session_pool.go) shares setup
  work within a partition. The client tracks previous QUIC success, PING
  timing and clock changes across its partitions. A session can remain
  alive for existing streams after GOAWAY stops new streams from using it.

## How a client runs

On the first dial, [proxy setup](../internal/net/tools/naive/naive_proxy_bin.go)
creates a [single-thread executor](../internal/base/single_thread_task_executor.go).
It installs the initial tasks and timers before starting the event loop.
One goroutine runs the protocol callbacks for all partitions, pooled sessions
and tunnels of that client. It can finish several steps before yielding.
Each client has its own queue. No goroutine is pinned to an OS thread.

The [default queue](../internal/base/task_queue_impl.go) receives immediate
tasks in posting order. The [sequence manager](../internal/base/sequence_manager_impl.go)
uses the [wake-up queue](../internal/base/wake_up_queue.go) to move due timers
to the delayed work queue as a group. Selection uses one [clock sample](../internal/base/lazy_now.go).
After the callback, the controller checks the next deadline against a fresh
sample. The [selector](../internal/base/task_queue_selector.go) compares the two queues
by enqueue order. While an immediate task is waiting, at most three delayed
tasks can run in a row. The [Go message pump](../internal/base/message_pump_io.go)
waits for a notification or the next deadline using one reusable timer.

DNS, dialing, certificate verification and blocking socket operations
can run concurrently. Their completions resume the protocol on the
client's queue. A pending read, a stalled application or a slow host
dial leaves the runner free to process other streams. CPU-intensive
protocol work on that queue can delay other tunnels on the same client.

The [application connection](../internal/net/tools/naive/client_socket.go)
provides blocking reads, writes and deadlines. It resumes the relay when
data or buffer space becomes available. A deadline on one tunnel leaves
the shared transport and other tunnels alone. Inside the relay,
[TLS](../internal/net/ssl/ssl_client_socket_impl.go),
[HTTP/2](../internal/net/http/spdy_proxy_client_socket.go) and
[HTTP/3](../internal/net/quic/quic_chromium_client_stream.go) use the
network sequence directly. Synchronous results continue the caller's
state machine. Only a pending operation retains a completion callback.

Closing the client cancels requests and tears down its pools on the
network queue. The caller waits outside the queue for active host calls
and transport cleanup. An operation that already timed out can return
later and release its own result. The runner stops accepting new tasks, cancels
future timers and drains runnable work. Host callbacks must respect
cancellation and connections must unblock pending I/O on close.

## Protocol reference

| Question | Where to look |
| --- | --- |
| Why are there extra requests, sockets or idle connections? | [Naive request flow, padding and cleanup](protocols/naive.md) |
| How does the proxy certificate get checked? What does ECH protect? | [TLS and certificate verification](protocols/tls.md) |
| When can a tunnel accept writes? How are resets and GOAWAY handled? | [HTTP/1.1, HTTP/2 and HTTP/3](protocols/http.md) |
| Why did the client open a second UDP socket? What happens on resumption? | [QUIC transport and migration](protocols/quic.md) |

The [URL implementation](../internal/url) handles host normalization,
relative links and effective ports. [Content filters](../internal/net/filter)
decode preamble responses using [Brotli](../internal/brotli),
[zlib](../internal/zlib) or [Zstandard](../internal/zstd) in reverse
encoding order. Brotli also handles compressed TLS certificates.
Application bytes pass through the tunnel without HTTP content decoding.

## Scope and compatibility

The library supports single-hop TCP CONNECT. Mihomo or another host can
supply listeners, routing and a chained dialer. The Go package itself
does not run a command-line proxy, accept inbound traffic, forward UDP
destinations or transparently redirect connections. It needs no working
directory, external executable, session files or system CA bundle.

The protocol code follows the client paths in
[NaiveProxy v154.0.8037.49-5](https://github.com/klzgrad/naiveproxy/tree/d04efe1ea4477c2db24a7d0e2f068b3bee931e45/src).
The OS, host connection and scheduler influence packet timing, TCP
segmentation and the order in which completions reach the queue. See [TLS read-ahead](protocols/tls.md#read-ahead-and-reuse)
and [QUIC migration](protocols/quic.md#local-port-migration) for specific
differences.

[Reference and interoperability tests](../tools/README.md) cover selected
protocol paths. The port has not undergone an independent security audit.
For the source layout and upstream comparison workflow, see
[Contributing](../CONTRIBUTING.md).
