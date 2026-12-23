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
| Locate upstream edits in Go | `review` | Git objects, Go and [tree-sitter](upstream/requirements.txt) |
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

## Review upstream changes

Run the optional source indexer from a checkout of this module. Supply a
local NaiveProxy Git repository containing the pinned revision and the
target commit. The tool reads Git objects and leaves both checkouts alone.
Use Linux or WSL with a C++17 compiler for `--generators`. You can reuse
a verified generator index without a native compiler.

```sh
python -m pip install -r tools/upstream/requirements.txt
python -m unittest tools.upstream.test_review
SRC=/path/to/naiveproxy
OUT=$(mktemp -d)
TARGET=$(git -C "$SRC" rev-parse HEAD)
python -m tools review "$SRC" --out "$OUT/base" --generators
python -m tools review "$SRC" --out "$OUT/diff" --baseline "$OUT/base" --to "$TARGET"
```

Choose a separate output directory for each run. To reproduce an earlier
source review, pass its directory as `--baseline` in place of `"$OUT/base"`.
A fresh index has no human decisions.

Start with `changes.csv`. Each row identifies a Git hunk and a possible Go
destination. Look at the old range in the pinned tree and the new range
in the target. One edit can affect several callers or generated files.
A reviewed range takes precedence over name guesses in the same file.
An insertion between functions, an added file or a binary change can
have only a file hint or an `unmapped` row. Check those rows manually.
A source edit can affect code outside the listed ranges through types,
feature flags, build settings and call sites.

| File | Contents |
| --- | --- |
| `functions.csv` | One row per production Go function, its digest, change since the baseline, review and note |
| `links.csv` | One row per possible source range and Go range, including overloads, shared code and reviewed branches |
| `removed.csv` | Previous functions with no current identity |
| `invalidated.csv` | Previous source ranges and reasons for withdrawing a decision during a pin change |
| `generated.csv` | Inputs, scripts and outputs. A path ending in `/` identifies a tree ID embedded in the generated header. |
| `summary.csv` | Function and line counts by review, with separate counts for locations, reviewed links, automatic candidates and structural matches |
| `changes.csv` | Impact of changes between the pin and `--to`, including generator and declaration hints |

### Maintain a review

Keep the CSV files together outside the source tree. Open them as UTF-8.
In `links.csv`, set `origin` to `reviewed` for a confirmed source location.
You can add rows for other callees, branches or defaults. Use one-based,
inclusive ranges in both files and describe the decision in `branch`.
In `functions.csv`, set `review` and record the scope or exception in
`note`. Leave the digest, identity, line numbers and revision intact.
Pass the edited directory to the next run as the baseline.

| Review | Meaning |
| --- | --- |
| `direct` | The selected upstream client path can be followed in order within the Go function. |
| `trace` | Following the path requires additional functions or moved state. |
| `behavior` | The implementations use different operations for the same intended result. |
| `different` | There is a known difference in behavior, policy, timing or supported inputs. |
| `host` | The whole function implements a Go binding or language facility. |
| `unreviewed` | The current body has no decision. |

The digest includes the receiver, signature and body. It omits the declared
function name. Only a unique unchanged digest can carry a review across a
move or rename. A changed body loses its decision. Its earlier locations
remain as `previous` hints, without branch offsets. Review callers and
shared declarations separately even if the function body stayed the same.

### Move a review to a new pin

Use `--to` while the old pin is still in place. Save the review directory
and its change list. Include the declarations, build flags and call sites
that determine the client path. For example, a QUIC session pool copies
its parameters at construction. A change to when the proxy sets a value
can affect every use of the copy.

Update the [pin and tree IDs](upstream/__init__.py) to the exact target,
port the changes and correct any stale paths in [mappings.tsv](upstream/mappings.tsv).
With both commits available in the same upstream repository, run

```sh
python -m tools generate "$SRC" --write
git diff -- internal
python -m tools review "$SRC" --baseline "$OUT/diff" --out "$OUT/moved" --rebase --generators
```

`--rebase` reads the old revision from the baseline. It writes a new CSV
directory and leaves Git history alone. In edited files it follows the
line shifts in the Git diff and checks the old and new bytes. An edited,
missing, renamed or ambiguous range, or an insertion at its edge, withdraws
the decision for the entire Go function. Check `invalidated.csv` for the
old locations. Other surviving locations for that function become
`previous` hints. The `change` column tracks Go edits separately.

Review every `unreviewed` row, `removed.csv`, stale mapping warnings and
the earlier `changes.csv`. Revisit any unrecorded dependencies, including
new callers or feature overrides. Record the checked locations and
decisions in a copy of the new review and pass that copy as `--baseline`
to a normal review at the new pin. Verify all generated files for a
release. Reusing an index without `--generators` requires unchanged
recorded inputs, scripts and outputs.

### Read the counts

The index uses the union of the [production build targets](upstream/source_index.py)
with cgo disabled. Generated files are tracked separately. Each function
contributes its nonblank, noncomment lines once, including braces. The
`non_host` row excludes only whole functions marked `host`. A mixed
function contributes all its lines.

Candidate selection uses [explicit mappings](upstream/mappings.tsv), file
headers, names and common C naming conventions. The structural filter
checks control keyword order (at least 0.75), size ratio (at least 0.5)
and shared terms (at least 0.25 of the smaller set or three terms).
`matches` counts functions with at least one passing automatic candidate.
Read `structural_matches` and the individual links to see ties.
`matches_in_review` counts matches that intersect a reviewed range in the
same source file. For example, a different overload may pass while the
reviewed overload fails. Check `overlaps_review` in `links.csv` for each
candidate. An empty value means there was no candidate or no reviewed range.
Even a matching range can hide an inverted comparison, a different error
or a disabled branch.
Only a reviewer assigns a decision. Use the [reference tests](#upstream-comparisons)
to check the affected behavior.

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
