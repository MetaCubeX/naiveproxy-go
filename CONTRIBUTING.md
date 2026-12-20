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

The host supplies dialing, DNS, clocks, cancellation and blocking I/O.
Keep those adaptations near their interfaces. Explain which callback a
goroutine replaces and who owns pending buffers or state. Leave protocol
decisions in the corresponding protocol code. Document any deliberate
difference next to the decision it affects.

For example, [naive_connection.go](internal/net/tools/naive/naive_connection.go)
controls forwarding and disconnect decisions. The adjacent
[naive_connection_io.go](internal/net/tools/naive/naive_connection_io.go)
runs the two directions of blocking I/O. Follow that split when extending
the relay.

### Source map

| Upstream file | Go entry points |
| --- | --- |
| `net/tools/naive/naive_proxy_bin.cc` | [Session setup and credentials](internal/net/tools/naive/naive_proxy_bin.go), [TLS configuration service](internal/net/ssl/naive_proxy_bin.go) |
| `net/quic/quic_session_pool.cc` | [HTTP/3 pool and aliases](internal/net/http3/quic_session_pool.go), [TLS configuration](internal/net/ssl/quic_session_pool.go), [transport setup](internal/quiche/quic/core/quic_session_pool.go) |
| `net/quic/quic_chromium_client_session.cc` | [Streams and handles](internal/net/http3/quic_chromium_client_session.go), [handshake and stream limits](internal/quiche/quic/core/quic_chromium_client_session.go), [migration](internal/quiche/quic/core/quic_chromium_client_session_path.go), [TLS options](internal/net/ssl/quic_chromium_client_session.go) |

The [symbol checker](tools/upstream/symbols.py) handles automatically matched
names. [mappings.tsv](tools/upstream/mappings.tsv) records explicit matches
as four tab-separated columns. Each row gives the upstream file and symbol,
then the Go file and symbol. A match establishes a source location. Use protocol
tests to check behavior.

## Updating the upstream revision

1. Compare the old and new upstream trees, including headers, callers,
   callbacks, feature defaults, trust policy and [licenses](licenses/README.md).
   Update the [pinned revision and tree IDs](tools/upstream/__init__.py).
2. Port changes along the same client paths. Update symbol mappings,
   reference drivers and tests as needed. Keep the production dependency
   graph compatible with [the dependency check](tools/check.py).
3. Update the [generators](tools/upstream/generate) and regenerate the
   tables and embedded resources. Review the generated diff. Run a fresh
   [upstream verification](tools/README.md#upstream-comparisons), then
   exercise the Mihomo outbound.
4. Update source links, file headers, version references, fixture digests
   and the [original client checksum](tools/diagnostics/original.py) for
   the new revision. Document any change to the wire behavior or defaults.
