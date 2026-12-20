# Third-party notices

[Home](../README.md) · [Project license](../LICENSE) · [Implementation scope](../docs/architecture.md#scope-and-compatibility)

This distribution includes Go ports, generated data and test tools derived
from [NaiveProxy v154.0.8037.49-5](https://github.com/klzgrad/naiveproxy/tree/d04efe1ea4477c2db24a7d0e2f068b3bee931e45)
and its dependencies. The source files retain their respective copyright
notices. The following table identifies the applicable license texts and
data sources.

| Component or data | License and source |
| --- | --- |
| NaiveProxy and Chromium networking and URL code | [LICENSE](../LICENSE) |
| Mozilla-derived URL parser | [url_parse.txt](url_parse.txt) |
| ICU UTF-8 decoding in Chromium | [icu.txt](icu.txt) |
| BoringSSL, PKI and cryptographic primitives | [boringssl.txt](boringssl.txt) |
| QUICHE, HTTP/2, HTTP/3, HPACK and QPACK | [quiche.txt](quiche.txt) |
| Abseil Base64, character conversion, string processing and chunked queues | [abseil.txt](abseil.txt) |
| Brotli decoder and dictionary | [brotli.txt](brotli.txt) |
| zlib decoder and Chromium chunk-copy optimizations | [zlib.txt](zlib.txt) and [LICENSE](../LICENSE) |
| Zstandard decoder | [zstd.txt](zstd.txt) |
| modp_b64 | [modp_b64.txt](modp_b64.txt) |
| Chrome Root Store, EV and interception policy data | [Chromium net](https://github.com/klzgrad/naiveproxy/tree/d04efe1ea4477c2db24a7d0e2f068b3bee931e45/src/net) and [LICENSE](../LICENSE) |
| [Public Suffix List](https://publicsuffix.org/list/) | [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/) |

The [Chromium data generator](../tools/upstream/generate/chromium.py)
builds the public suffix automaton from
[effective_tld_names.gperf](https://github.com/klzgrad/naiveproxy/blob/d04efe1ea4477c2db24a7d0e2f068b3bee931e45/src/net/base/registry_controlled_domains/effective_tld_names.gperf)
in the pinned source tree.

Mihomo binaries that incorporate this library are also subject to
[Mihomo's GNU GPL v3 license](https://github.com/MetaCubeX/mihomo/blob/Alpha/LICENSE)
and the licenses of its other dependencies.
