# Contributing to naiveproxy-go

[Home](README.md) · [Architecture](docs/architecture.md) · [Test commands](tools/README.md)

The public API lives in [client.go](client.go). The protocol code under
[internal](internal) follows the client paths of
[NaiveProxy v154.0.8037.49-5](https://github.com/klzgrad/naiveproxy/tree/d04efe1ea4477c2db24a7d0e2f068b3bee931e45/src).
A useful change is one that another reader can check against the matching
upstream file, function and call sequence.

## Before submitting a change

Use Go 1.20 or later. Format the Go files you change with `gofmt` and run
these commands from the repository root.

```sh
go test ./...
go vet ./...
```

- For a public API change, update the [Go guide](docs/usage.md), Go
  documentation and [example](example_test.go) where applicable.
- For a change affecting Mihomo users, check the [node options](docs/mihomo.md)
  and [sample configuration](examples/mihomo.yaml). Run the
  [Mihomo integration tests](tools/README.md#test-with-mihomo).
- For protocol changes, identify the upstream revision, files and functions.
  Exercise the affected paths with [reference tests](tools/README.md#upstream-comparisons)
  or an [independent peer](tools/README.md#interoperability).
- Describe the user-visible effect, tests run and any remaining behavior
  differences in the pull request. Leave local credentials, private keys,
  logs and build output outside the repository.

## Follow the upstream source

Start with the upstream caller and read through the relevant client path.
Keep the source path and copyright notice in each ported file. Group code
by its original file or class. When a file needs splitting, keep related
functions together and retain a common filename prefix.

Preserve function responsibilities, field and parameter meanings, local
names and state names. Apply Go visibility and initialism conventions.
Keep branches in the same order, including early returns, error handling,
numeric widths and rounding. Separate checks that can change independently
upstream should remain easy to compare.

Keep blocking host I/O outside the client's
[network sequence](internal/base/single_thread_task_executor.go). A synchronous result
continues the current state machine immediately. Only `ERR_IO_PENDING`
arms a completion callback. Return host results to the owning queue and
invalidate outstanding callbacks when their owner disconnects. Use
`PostTask` to yield. Calling `Call` from a task on the same runner would
wait for itself.

Keep scheduling policy in the matching Chromium source units. Timers
belong on the owning sequence. Use the explicit task runner where the
original obtains the current default. The client uses a single queue at
the default priority and an outer run loop. The [Go pump](internal/base/message_pump_io.go)
provides waits and wake-ups. [Host bindings](internal/base/single_thread_task_runner_io.go)
handle cancellation, blocking cleanup and shutdown.

For example, [naive_connection.go](internal/net/tools/naive/naive_connection.go)
owns both forwarding directions and decides when to disconnect. The
adjacent [naive_connection_io.go](internal/net/tools/naive/naive_connection_io.go)
binds those callbacks to the application socket and transport. Keep
pending buffer ownership explicit and explain deliberate differences
next to the decision they affect.

### Source map

| Upstream file | Go entry points |
| --- | --- |
| `base/task/single_thread_task_executor.cc` | [Executor setup](internal/base/single_thread_task_executor.go), [proxy startup](internal/net/tools/naive/naive_proxy_bin.go) |
| `base/task/sequence_manager/` | [Task queue](internal/base/task_queue_impl.go), [wake-ups](internal/base/wake_up_queue.go), [selection](internal/base/task_queue_selector.go), [sequence manager](internal/base/sequence_manager_impl.go), [controller](internal/base/thread_controller_with_message_pump_impl.go) |
| `base/timer/timer.cc` | [One-shot and repeating timers](internal/base/timer.go) |
| `net/tools/naive/naive_proxy_bin.cc` | [Session setup and credentials](internal/net/tools/naive/naive_proxy_bin.go), [TLS configuration service](internal/net/ssl/naive_proxy_bin.go) |
| `net/socket/transport_connect_job.cc` | [Connection stages](internal/net/socket/transport_connect_job.go), [per-address attempt](internal/net/socket/transport_connect_sub_job.go), [host calls](internal/net/socket/transport_connect_job_io.go) |
| `net/quic/quic_chromium_packet_reader.cc` | [ReadMultiple processing](internal/quiche/quic/core/quic_chromium_packet_reader.go), [socket reads](internal/quiche/quic/core/quic_chromium_packet_reader_io.go) |
| `net/spdy/` | [HTTP/2 session](internal/net/http/spdy_session.go), [stream](internal/net/http/spdy_stream.go), [proxy socket](internal/net/http/spdy_proxy_client_socket.go), [buffers and framer](internal/net/spdy) |
| `net/quic/quic_session_pool.cc` | [Session pool and transport setup](internal/net/quic/quic_session_pool.go), [crypto configuration ownership](internal/net/quic/quic_session_pool_crypto.go), [socket creation and probes](internal/net/quic/quic_session_pool_io.go) |
| `net/quic/quic_chromium_client_session.cc` | [Stream requests, handles and session lifetime](internal/net/quic/quic_chromium_client_session.go), [handshake and packet callbacks](internal/quiche/quic/core/quic_chromium_client_session.go), [migration](internal/quiche/quic/core/quic_chromium_client_session_path.go), [TLS options](internal/net/ssl/quic_chromium_client_session.go) |
| `quiche/quic/core/http/` | [Session and static streams](internal/quiche/quic/core/quic_spdy_session.go), [request stream](internal/quiche/quic/core/quic_spdy_stream.go), [HTTP/3 decoder](internal/quiche/quic/core/http_decoder.go), [QPACK codecs](internal/quiche/quic/core/qpack), [encoder and decoder send streams](internal/quiche/quic/core/qpack_send_stream.go) and [receive streams](internal/quiche/quic/core/qpack_receive_stream.go) |
| `third_party/boringssl/src/include/openssl/` | [Client API constants](internal/boringssl/ssl/ssl.go), [record and handshake types](internal/boringssl/ssl/ssl3.go), [TLS extension IDs](internal/boringssl/ssl/tls1.go) |
| `third_party/boringssl/src/ssl/internal.h` | [Handshake, record, connection and session state](internal/boringssl/ssl/internal.go) |
| `third_party/boringssl/src/ssl/ssl_lib.cc` | [Connection setup, QUIC input and handshake](internal/boringssl/ssl/ssl_lib.go), [Go I/O and cancellation](internal/boringssl/ssl/ssl_lib_io.go) |

The [symbol checker](tools/upstream/symbols.py) handles automatically matched
names. [mappings.tsv](tools/upstream/mappings.tsv) records explicit matches
as four tab-separated columns. Each row gives the upstream file and symbol,
then the Go file and symbol. Keep each upstream file in one block, in source
order. For example, `do_read_server_hello` occurs in both `handshake_client.cc`
and `tls13_client.cc`. The latter maps to `handshake.doReadServerHelloTLS13`.
A match establishes a source location. Use protocol tests to check behavior.

## Updating the upstream revision

1. Before changing the pin, [review the upstream diff](tools/README.md#review-upstream-changes).
   Save the old review and check every hunk, including unmapped files.
   Follow callers, callbacks, headers, trust policy and [licenses](licenses/README.md).
   Check the release build flags and the overrides in `naive_proxy_bin.cc`
   alongside Chromium feature defaults. Record any settings a decision
   depends on as separate source ranges.
2. Update the [revision and tree IDs](tools/upstream/__init__.py), port
   changes along the same client paths and update symbol mappings,
   [generators](tools/upstream/generate), reference drivers and tests.
   Regenerate the tables and embedded resources and inspect their diff.
3. [Migrate the review](tools/README.md#move-a-review-to-a-new-pin).
   Recheck invalidated ranges, changed Go functions and affected callers.
   Check [production dependencies](tools/check.py), run a fresh
   [upstream verification](tools/README.md#upstream-comparisons) and
   exercise the [Mihomo outbound](tools/README.md#test-with-mihomo).
4. Update source links, file headers, version references, fixture digests
   and the [original client checksum](tools/diagnostics/original.py) for
   the new revision. Document any change to the wire behavior or defaults.
