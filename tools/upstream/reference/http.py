"""Build the pinned HTTP client header methods, CONNECT parser and MODP."""

import os
import re

from tools import ROOT
from tools.upstream import source as get

from . import http_auth, run


def build(repo, out):
    dest = out / "http-ref"
    dest.mkdir(parents=True, exist_ok=True)

    def http(file):
        return get(repo, "net/http/" + file)

    def take(file, *ranges):
        lines = http(file).splitlines()
        return "\n".join("\n".join(lines[start - 1 : end]) for start, end in ranges)

    def strip(src):
        return re.sub("^#include .*?$", "", src, flags=re.MULTILINE)

    util = http("http_util.h")
    request = http("http_request_headers.h")
    response = take(
        "http_response_headers.cc",
        (133, 196),
        (200, 214),
        (581, 856),
        (940, 949),
        (966, 998),
        (1523, 1552),
        (1577, 1597),
        (1631, 1636),
    )
    pieces = [
        strip(get(repo, "base/strings/string_tokenizer.h")),
        strip(http("http_version.h")),
        "namespace net { class HttpResponseHeaders; class HttpUtil { public:",
        util[
            util.index("static bool IsValidHeaderName") : util.index(
                "static std::string ExpandLanguageList"
            )
        ],
        util[
            util.index("static bool HeadersContainMultipleCopiesOfField") : util.index(
                "}  // namespace net"
            )
        ],
        request[
            request.index("class NET_EXPORT HttpRequestHeaders") : request.index(
                "base::DictValue NetLogParams"
            )
        ],
        request[
            request.index("HeaderVector::iterator FindHeader") : request.index(
                "}  // namespace net"
            )
        ],
        '#include "response.h"',
        take("http_util.cc", (41, 50), (500, 847), (1012, 1207), (1316, 1334)),
        take("http_request_headers.cc", (46, 215), (283, 311)),
        response,
        "}  // namespace net",
        strip(http("http_auth_challenge_tokenizer.h")),
        strip(http("http_auth_challenge_tokenizer.cc")),
        "namespace net {",
        take("http_auth_handler_basic.cc", (43, 58)),
        "}  // namespace net",
    ]
    (dest / "methods.h").write_text("\n".join(pieces))
    for name in ("modp_b64.cc", "modp_b64.h", "modp_b64_data.h"):
        (dest / name).write_text(get(repo, "third_party/modp_b64/" + name))
    data = ROOT / "internal/net/http/testdata"

    def method(name, start):
        src = http(name)
        i = src.index(start)
        return src[i : src.index("\n}", i) + 2]

    def parser(start):
        return method("http_stream_parser.cc", start)

    # The test runs the CONNECT header path. Drop only the multiline
    # content-length diagnostic, which needs C++23 optional::transform.
    parse = parser("int HttpStreamParser::ParseResponseHeaders(")
    parse = parse[: parse.index("  DVLOG(1)")] + parse[parse.rindex("  return OK;") :]
    stream = [
        "namespace net {",
        method(
            "http_response_headers.cc",
            "scoped_refptr<HttpResponseHeaders> HttpResponseHeaders::TryToCreate(",
        ),
        method(
            "http_response_headers.cc",
            "std::optional<base::ByteSize> HttpResponseHeaders::GetContentLength(",
        ),
        '#include "stream_adapters.h"',
        parser("int HttpStreamParser::DoReadHeaders()"),
        parser("int HttpStreamParser::HandleReadHeaderResult("),
        parser("int HttpStreamParser::FindAndParseResponseHeaders("),
        parse,
        parser("void HttpStreamParser::CalculateResponseBodySize()"),
        parser("bool HttpStreamParser::IsMoreDataBuffered() const"),
        "}",
    ]
    (dest / "stream_methods.h").write_text("\n".join(stream))
    (dest / "stream_sizes.h").write_text(take("http_stream_parser.h", (163, 169)))
    (dest / "auth_methods.h").write_text(http_auth.methods(repo, take, strip))
    for name in ("reference", "stream", "auth"):
        run(
            os.environ.get("CXX", "c++"),
            "-std=c++20",
            "-O2",
            "-I" + str(dest),
            "-I" + str(data),
            data / (name + ".cc"),
            dest / "modp_b64.cc",
            "-o",
            dest / name,
        )
