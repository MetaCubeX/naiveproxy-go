# TLS and certificate verification

[Architecture](../architecture.md) · [Mihomo TLS options](../mihomo.md#fixed-ip-and-private-ca) · [Go trust settings](../usage.md#trust-roots-and-credentials) · [Upstream BoringSSL](https://github.com/klzgrad/naiveproxy/tree/d04efe1ea4477c2db24a7d0e2f068b3bee931e45/src/third_party/boringssl/src)

HTTPS and QUIC authenticate the proxy. The name to verify is `ServerName`
(`sni` in Mihomo), which defaults to the proxy address in `Server`. When
you dial an IP address for a proxy with a DNS certificate, set the logical
name explicitly. Any TLS connection inside the tunnel has its own trust
policy.

## Certificate verification

The default [Chrome Root Store](../../internal/net/cert/trust_store_chrome.go)
is version 39 with 115 TLS roots. It ships with the module. The client
uses the chain and stapled OCSP response supplied by the server. It does
not use the OS trust store or make AIA, OCSP or CRL requests. If verification
fails despite a trusted root, check whether the server is sending its
intermediate certificates.

[Custom roots](../../internal/net/cert/x509_certificate.go) replace the
entire set of trusted anchors for that client at
[construction](../../internal/net/cert/system_trust_store.go). The client
retains metadata about EV policies, known public roots and trust anchor
IDs. That metadata grants no additional trust.

The verification path has two layers.

1. [Chromium's verifier](../../internal/net/cert/cert_verify_proc.go) checks
   the hostname, applies trust policy and maps failures to network errors.
2. [BoringSSL PKI](../../internal/boringssl/pki) parses DER, builds paths
   and verifies signatures and certificate constraints against the same
   trust configuration.

The [built-in verifier](../../internal/net/cert/cert_verify_proc_builtin.go)
tries EV policy for eligible certificates. If it cannot find a valid path
and time remains, it tries ordinary domain validation. Until an asynchronous
verification completes, OCSP remains unchecked and revocation status is
unknown. Cancellation leaves those statuses unchanged.

The [HTTPS socket](../../internal/net/ssl/ssl_client_socket_impl.go) keeps the
chain sent by the peer separate from the path selected by the verifier.
Its [connection information](../../internal/net/ssl/ssl_info.go) records
both chains, the verification status and whether the root is known.

[QUIC verification](../../internal/net/quic/crypto/proof_verifier_chromium.go)
also checks whether the root is a known public root. A private root is
allowed for the proxy host in the session pool's forced-QUIC origins.
This policy applies even to cached results. It preserves the usual chain,
name and validity checks. An empty set allows no hosts. An explicit empty
string in the set means `force_quic_everywhere`.

### Caching and time

The [verification cache](../../internal/net/cert/caching_cert_verifier.go)
is shared by one client's partitions. It caches both successful and failed
results for 1800 seconds from the start of verification. An entry can
outlive the certificate's expiration time. Resumption runs verification
again and can use the cache. At 256 entries, inserting a new key first
[removes expired entries](../../internal/net/base/expiring_cache.go).
If the cache is still full, it evicts the smallest request digest in
byte order.

[Concurrent checks](../../internal/net/cert/coalescing_cert_verifier.go)
for identical inputs share one job. Each socket owns a request until the
check completes or the socket disconnects. Removing the last request
detaches the worker's reply. A late result cannot update the cache or
complete a new job for the same name.

Cache hits return synchronously. On a miss, the worker posts its result
to the client's network sequence. That sequence updates the cache and
resumes the [TLS socket](../../internal/net/ssl/ssl_client_socket_impl.go)
or [QUIC handshake](../../internal/quiche/quic/core/tls_handshaker.go)
directly. A callback can cancel another request for the same job.

The [worker](../../internal/net/cert/multi_threaded_cert_verifier.go)
samples time when it runs. Cache lookup, the start of a cache entry,
path building, OCSP and certificate transparency checks sample time
independently. Certificate validity uses wall time. The remaining task
budget uses monotonic time. Both use microsecond precision.

## Handshake

Each [network session](../../internal/net/http/http_network_session.go)
creates a [TLS session cache](../../internal/net/ssl/ssl_client_session_cache.go) and passes it to the
[TLS client context](../../internal/net/ssl/ssl_client_socket.go).
The [configuration service](../../internal/net/ssl/naive_proxy_bin.go)
supplies supported groups, initial key shares, non-MTC trust anchor IDs and
the ECH policy. TCP takes a configuration snapshot when it constructs the
context. Each QUIC [pool partition](../../internal/net/quic/quic_session_pool_crypto.go)
reads group preferences from the service when it creates its own proof verifier
and ticket cache. Each connection
[selects ECH and trust anchors](../../internal/net/ssl/quic_chromium_client_session.go)
using its own hostname and endpoint metadata.

The [TCP](../../internal/net/ssl/ssl_client_socket_impl.go) and
[QUIC](../../internal/quiche/quic/core/tls_client_connection.go) contexts
register verification and ticket callbacks. Each SSL stores its owner in
a single [ex_data slot](../../internal/boringssl/ssl/ssl_lib.go). The
callbacks read the peer chain, stapled response and SCT list from the
current session. Ticket callbacks can still reach the owner after the
handshake configuration has been released.

| Transport | TLS and application protocols |
| --- | --- |
| HTTPS | TLS 1.2 or 1.3. ALPN offers `h2` before `http/1.1`. A [recorded fallback](../../internal/net/http/serverproperties/http_server_properties.go) offers only `http/1.1` and omits ALPS. HTTP/2 rejects static RSA key exchange and CBC. |
| QUIC | TLS 1.3 with `h3`. The [QUIC handshaker](../../internal/quiche/quic/core/tls_client_handshaker.go) exchanges secrets and CRYPTO data with TLS. [Resumption](quic.md#resumption-and-early-data) uses a separate ticket cache. |

The [TLS state machine](../../internal/boringssl/ssl) manages extensions,
key exchange, record protection, tickets and post-handshake messages.
The [default groups](../../internal/net/ssl/ssl_config_service.go) in
preference order are X25519MLKEM768, X25519, P-256 and P-384. The first
ClientHello includes key shares for the first two.

The [group setters](../../internal/boringssl/ssl/ssl_lib.go) validate IDs
and duplicates. Explicit key shares must be an ordered subsequence of
supported groups. Changing the groups clears only an incompatible share
selection. Omitting the selection uses defaults. An explicitly empty
selection suppresses real initial shares but can retain a GREASE entry.
The [handshake](../../internal/boringssl/ssl/handshake.go) reuses its
GREASE seed across retries within the same handshake.

[Cipher ordering](../../internal/boringssl/crypto/aead/e_aes.go) and ECH
algorithm selection depend on AES acceleration. Upstream checks CPU
features at runtime. The Go client assumes acceleration on x86 and ARM
and uses the software preference elsewhere. A processor without the
expected instructions can therefore produce a different ClientHello.

The client advertises trust anchor IDs only when the
[list](../../internal/net/ssl/ssl_config_service.go) is nonempty. A peer
match can be queried until the handshake object is released. Server
handshake padding is off by default. The [extension parser](../../internal/boringssl/ssl/extensions.go)
distinguishes an absent request from a zero-length request and rejects
unsolicited responses, inconsistent lengths and responses below TLS 1.3.

## ECH

With no ECH resolver, the client sends GREASE. This preserves the default
ClientHello profile while leaving the proxy name visible. Enabling
[Mihomo ECH](../mihomo.md#encrypted-clienthello) or supplying
[Config.ResolveECH](../usage.md#encrypted-clienthello) selects strict ECH.
The host supplies the configuration list. The TLS layer makes no DNS
queries.

1. [Configuration selection](../../internal/boringssl/ssl/encrypted_client_hello.go)
   chooses the first usable X25519 and HKDF-SHA256 configuration. The
   [HPKE sender](../../internal/boringssl/crypto/hpke/hpke.go) supports
   AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305. Without AES hardware
   the client prefers ChaCha20-Poly1305 when offered.
2. The [extension writer](../../internal/boringssl/ssl/extensions.go)
   produces both the complete and compressed inner ClientHello. The true
   proxy name and any resumption PSK identity stay inside. The outer
   ClientHello uses the selected configuration's public name.
3. The [TLS 1.3 handshake](../../internal/boringssl/ssl/tls13_client.go)
   checks the acceptance signal in HelloRetryRequest and ServerHello.
   Acceptance switches the handshake to the inner transcript.

If an HTTPS proxy rejects ECH, the [TLS socket](../../internal/net/ssl/ssl_client_socket_impl.go)
verifies the public name. Only a valid certificate and Finished message
can authenticate a replacement configuration. The
[connect job](../../internal/net/socket/ssl_connect_job.go) can then retry
once at the same address without a new DNS lookup. An empty replacement
cannot start a cleartext-name handshake under the strict policy.

The public name authenticates only the retry configuration. Even if the
server completes the outer TLS 1.3 handshake, the
[client sends an `ECH_REQUIRED` alert](../../internal/net/ssl/reference_test.go)
and never sends a proxy request on that connection. A public-name
certificate failure returns `ERR_ECH_FALLBACK_CERTIFICATE_INVALID`.
QUIC ends the failed session without the TCP replacement retry.

## Session resumption

The [TCP socket](../../internal/net/ssl/ssl_client_socket_impl.go) validates
the name, supported groups and key shares before taking a ticket. An IP
literal omits SNI. Empty names, names over 255 bytes and embedded NULs fail
validation.

The socket records the cache generation before the first lookup. A flush
advances the generation, so tickets from earlier handshakes cannot refill
the cache. The first lookup uses the logical proxy host, port and partition
key. On a miss the client adds the peer IP address to the key. Static RSA
sessions are tied to the IP. The client skips storing one if the
transport's `RemoteAddr()` provides no usable IP.

The [TCP session cache](../../internal/net/ssl/ssl_client_session_cache.go)
holds up to 1024 keys per client in least-recently-used order. Each lookup
checks the matching entry's lifetime. Every 256 lookups the cache purges
expired entries. TLS 1.2 sessions can be reused. TLS 1.3 keeps up to two
tickets per key, consumes the newest first and disables 0-RTT over TCP.
[Resumption tests](../../internal/net/ssl/reference_test.go) cover static
RSA, ECDHE, TCP address changes and partition isolation.

Both transports use the same [current session query](../../internal/boringssl/ssl/ssl_session.go).
It checks the established session, early-data session, newly negotiated
session and remaining resumption candidate in that order. Cipher, group,
peer signature algorithm and ALPS queries follow that choice. The handshake
commits its session before invoking the cache callback.

## Alerts and retries

The [HTTPS connect job](../../internal/net/socket/ssl_connect_job.go)
can retry once after a close, reset, protocol error or version or cipher
mismatch during the handshake. Certificate failures return directly. The
authenticated [ECH retry](#ech) has its own conditions.

The [error mapper](../../internal/net/ssl/openssl_ssl_util.go) handles
pending I/O first. It then maps peer alerts and local failures using
BoringSSL reason codes. The [socket](../../internal/net/ssl/ssl_client_socket_impl.go)
refines client certificate and signature errors. Go error chains retain
the handshake failure marker following ClientHello. A peer fatal alert or
an I/O wait does not generate a corresponding local fatal alert.

An incompatible key usage can fail TLS 1.2 during client key exchange.
TLS 1.3 sends `illegal_parameter` upon receiving the leaf certificate.
[Both paths](../../internal/net/ssl/reference_test.go) report
`ERR_SSL_KEY_USAGE_INCOMPATIBLE`. The client rejects renegotiation and
offers no interactive client certificate selection.

## Read-ahead and reuse

The [record buffer](../../internal/boringssl/ssl/ssl_buffer.go) reads a
five-byte header before the declared record body. `SSL_peek` and partial
`SSL_read` operations retain undelivered plaintext. The
[BIO adapter](../../internal/net/ssl/socket_bio_adapter.go) allocates a
17 KiB read buffer and 17 KiB circular write buffer on demand. A write
acknowledges bytes copied into the ring. Buffers held by the transport
stay allocated until its callback returns.

On `WANT_WRITE` the [record layer](../../internal/boringssl/ssl/s3_pkt.go)
requires the same input buffer on retry. A timeout from a Go BIO returns
ownership to its caller. The [Go adapter](../../internal/boringssl/ssl/ssl_lib_io.go)
copies the pending plaintext so the next write can resume with the same
bytes at a new address. Further `WANT_WRITE` retries use that address.
The Go BIO caller can receive a plaintext count together with an error.
At the Chromium socket boundary, `DoPayloadWrite` returns only the mapped
error in that case. Only a positive result marks the socket as used.

While ClientHello is still being written, the BIO can read an early alert
or EOF. If a transport write fails while a read is pending, the adapter
signals read readiness. The BIO delivers buffered input before reporting
the write error. An application write deadline affects only the relay's
write operation.

### When reading begins

On a successful handshake, the [TLS socket](../../internal/net/ssl/ssl_client_socket_impl.go)
queues a peek. If `Connect` returned `ERR_IO_PENDING`, `doConnectCallback`
resumes the connection job immediately. The queued peek waits for the
current task to return.

- HTTP/1.1 can send CONNECT and read response headers synchronously before
  the first peek. Read-ahead starts when I/O first blocks or the tunnel
  succeeds synchronously.
- HTTP/2 [checks the pool again](../../internal/net/http/http_proxy_connect_job.go)
  and closes a redundant TLS connection before its peek runs. A new
  [session](../../internal/net/http/spdy_session.go) queues the preface
  write and then the first read. The connection job applies ALPS and
  requests a stream before yielding. The queued tasks then run in order,
  starting with the TLS peek. A pending write leaves the read loop free
  to process SETTINGS.
- QUIC reads datagrams through its own transport.

A pending peek waits through `WANT_READ` or `WANT_WRITE`. Completion
advances the handshake, peek, application read and application write in
that order. If both operations finish, the [TLS socket](../../internal/net/ssl/ssl_client_socket_impl.go)
runs the read callback first. That callback can disconnect the socket,
which cancels the write callback. Each operation releases its buffer and
callback before invoking user code. A read continues while it has
plaintext, room in the caller's buffer and buffered ciphertext. If an error follows
plaintext, the next read reports it.

[TLS writes](../../internal/boringssl/ssl/ssl_lib.go) can advance a pending
handshake. TLS 1.2 False Start can allow application data before the
server's Finished, except on ECH rejection. On a completed TLS connection
a transport half-close sends `close_notify` and drains writes. Shutdown
during a handshake skips the alert.

### Optional host interfaces

The TCP job passes the same [host stream](../../internal/net/base/stream_socket_io.go)
to TLS and the BIO. It runs blocking reads and writes off the network
sequence. If a read returns data and an error, the next nonempty read
receives the error without reading the host again. The [BIO callbacks](../../internal/net/ssl/socket_bio_adapter_io.go)
keep ciphertext buffers alive until the transport returns them.

A host implementing either of these optional methods can return `(0, nil)`
to indicate pending I/O and then call back once. A synchronous read at
end of stream returns `io.EOF`.

| Method | Buffer ownership while pending |
| --- | --- |
| `ReadIfReady([]byte, func(error)) (int, error)` | Releases the read buffer. The callback passes `nil` when a retry is possible. |
| `WriteAsync([]byte, func(int, error)) (int, error)` | Keeps the input read-only until the callback reports the byte count and error. |

On the HTTP/2 side of TLS, `ClientSocket.ReadIfReady` uses
`ERR_IO_PENDING` for a wait and `(0, nil)` for synchronous EOF.
Canceling a readiness notification can leave a transport read active for
a peek or a concurrent write.

Hosts can supply nonblocking `IsConnected() bool` and
`IsConnectedAndIdle() bool` methods. The TLS socket must have connected
successfully and remain open. A retained application buffer or unconsumed
BIO ciphertext prevents idle reuse. A readiness callback alone, plaintext
held by `SSL_peek` and pending bytes in the write ring do not independently
make a connection busy.

A standard `net.Conn` lacks synchronous `MSG_PEEK`. The adapter relies on
observed errors and visible buffered input. Application deadlines apply
to the relay. An I/O error on the host connection, including a timeout,
can fail the shared TLS transport. For connections exposing `Reader() *bufio.Reader`
and `Buffered() int`, the adapter inspects the buffer only when no underlying
read owns it.

After negotiation of HTTP/1.1, [idle monitoring](../../internal/net/ssl/ssl_client_socket_impl_io.go)
can request a one-byte transport read after `DoPeek`. The bytes stay in the
BIO for the next TLS operation. Application I/O stops further probes.
Whether the response headers are available synchronously can change what
read-ahead observes and how many preamble requests the proxy receives.
[Socket comparisons](../../internal/net/ssl/socket_reference_test.go)
exercise partial records, pending writes, deferred errors and idle checks.
