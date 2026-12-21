# Testing and maintenance tools

[Contributing](../CONTRIBUTING.md) · [Architecture](../docs/architecture.md) · [Mihomo user guide](../docs/mihomo.md)

Run these commands from the `naiveproxy-go` repository root. The tools
are optional for library users. Go 1.20 or later can build the client and
run the regular tests from a checkout.

```sh
go test ./...
go vet ./...
```

The extended checks use Python 3.11. Run `python -m tools --help` or
append `--help` to any subcommand for its options. The shell examples
below use a POSIX shell.

| Task | Command | Additional requirements |
| --- | --- | --- |
| Check production dependencies, embedded files and Go tests | `check` | Go |
| Test the outbound in Mihomo | `mihomo` | Mihomo source tree with the Naive outbound |
| Compare generated tables | `generate` | Pinned upstream Git objects, `gofmt` and a C++17 compiler |
| Compare against upstream implementations | `verify` | Linux or WSL, upstream sources, C and C++ toolchains |
| Compare proxy requests against the original client | `compare` | Pinned Linux ARM64 executable, QEMU and Python peers |
| Measure throughput and memory | `bench` | Linux, a Naive-enabled Caddy build and OpenSSL |

## Regular checks

```sh
python -m tools check
```

The [dependency check](check.py) walks packages reachable from the public
client with `CGO_ENABLED=0`. It checks the embedded resource list and limits
production dependencies to this module and the standard library. It also
checks for imports of complete TLS, HTTP, certificate and compression
stacks. The command then runs `go vet` and the Go tests.

Use `--race` on a platform that supports the Go race detector with cgo and
a C compiler. Use `-v` to see individual tests and skips.

## Test with Mihomo

Point the command at a Mihomo checkout that includes the built-in Naive
outbound. Use the Go toolchain and dependencies required by that checkout.

```sh
MIHOMO=/path/to/mihomo
python -m tools mihomo "$MIHOMO"
python -m tools mihomo "$MIHOMO" --smoke
```

The [test runner](mihomo/build.py) copies Mihomo's `go.mod` and `go.sum`
to a temporary directory and selects this library checkout for the test
build. It checks the outbound dependency path, then runs Mihomo's
`TestInboundNaive_` tests in `listener/inbound`. These pair the outbound
with a local Naive listener over HTTP, HTTP/2 and QUIC, including ECH
and UDP over TCP. The command leaves Mihomo's module files and Go workspace
untouched. The two repositories can be anywhere on disk.

[Smoke tests](mihomo/smoke.py) send traffic through a loopback SOCKS
listener and two authenticated HTTP nodes sharing an address. The tests
check credentials, headers and payloads. To keep the test binary, pass
`--build /path/to/output`. Otherwise builds and runtime files stay in
temporary directories.

For HTTPS and QUIC, supply a Caddy executable built with
[klzgrad/forwardproxy](https://github.com/klzgrad/forwardproxy) and make
the `openssl` command available. These tests issue temporary certificates.

```sh
CADDY=/path/to/caddy
python -m tools mihomo "$MIHOMO" --caddy-test "$CADDY"
python -m tools mihomo "$MIHOMO" --caddy-test "$CADDY" --curl-test "$(command -v curl)"
python -m tools mihomo "$MIHOMO" --caddy-test "$CADDY" --timeout-test
```

The [Caddy tests](mihomo/caddy.py) check per-node trust, routing,
authentication and multiplexing over HTTP/2 and HTTP/3. The curl variant
uses an HTTPS destination with its own trust root. The timeout variant
keeps streams active across partition rotation and waits for an idle scan.
Run those two variants separately.

## Interoperability

The optional [Python peers](interop) listen on loopback and test HTTP/2,
HTTP/3 and QUIC independently. Install their [dependencies](interop/requirements.txt)
in a virtual environment.

```sh
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install -r tools/interop/requirements.txt
python -m tools check --interop -v
```

Set `NAIVE_CADDY` to the absolute path of the Caddy build described above
to include the [proxy integration tests](../internal/integration/caddy_test.go).
The Go test suite skips optional tests when their external peers are absent.

## Upstream comparisons

Use a local [NaiveProxy Git repository](https://github.com/klzgrad/naiveproxy)
that contains [v154.0.8037.49-5](https://github.com/klzgrad/naiveproxy/tree/d04efe1ea4477c2db24a7d0e2f068b3bee931e45).
The [revision check](upstream/__init__.py) reads the pinned Git objects
regardless of the checked-out branch. Full verification also needs
`tar`, `ar`, OpenSSL and a compiler supporting C++20. Set `CC` and `CXX`
to choose the compilers.

```sh
SRC=/path/to/naiveproxy
OUT=$(mktemp -d)/reference
python -m tools generate "$SRC"
python -m tools verify "$SRC" "$OUT"
```

The [generators](upstream/generate) compare the existing files by default
and return a nonzero status on differences. To deliberately update the
generated files, run `python -m tools generate "$SRC" --write` and inspect
the changes. Generated resources include branding, versions, protocol
constants, cryptographic tables, compression dictionaries, public suffix
data and trust data.

[Verification](upstream/verify.py) checks the revision, generated files,
[symbol mappings](upstream/symbols.py) and [TLS state transitions](upstream/tls_states.py).
It then builds [C and C++ reference programs](upstream/reference) in a new
directory outside this repository. The `testdata` directories contain
drivers and fixtures. The Go reference tests compare both implementations
on the same inputs.

After a Go-only change, reuse a successful reference build for the same
revision. Choose a fresh output directory after changes to the revision,
native drivers or compiler flags. With the optional dependencies installed,
the following command combines reference tests, interoperability and race
detection.

```sh
CGO_ENABLED=1 NAIVE_CADDY=/path/to/caddy \
    python -m tools verify "$SRC" "$OUT" --reuse --interop --race -v
```

## Diagnostics

Extract the static ARM64 executable from
[naiveproxy-v154.0.8037.49-5-openwrt-aarch64_generic-static.tar.xz](https://github.com/klzgrad/naiveproxy/releases/download/v154.0.8037.49-5/naiveproxy-v154.0.8037.49-5-openwrt-aarch64_generic-static.tar.xz).
The [request comparison](diagnostics/compare.py) checks its
[pinned SHA-256 digest](diagnostics/original.py), runs it through QEMU
and compares headers, preamble order, padding and payloads on loopback.
Add `--observe-peek` to inspect TLS
read-ahead timing for HTTP/1.1 over HTTPS.

```sh
python -m tools compare /path/to/naive --qemu /path/to/qemu-aarch64-static
python -m tools bench /path/to/caddy --many
```

The [benchmark](diagnostics/bench.py) builds a temporary Go client and
measures throughput, process RSS and Go heap use on Linux. `--many` adds
a run with 64 active clients. Both diagnostic commands accept `--repeat N`.
