"""Build pinned Naive padding, request-header and HTML routines for differential tests.
Requires the URL, HTTP and QUICHE test trees.
"""

import os
import re

from tools import ROOT
from tools.upstream import source as get

from . import run


def build(repo, out, quiche):
    dest = out / "naive-ref"
    dest.mkdir(parents=True, exist_ok=True)

    def naive(name):
        return re.sub(
            "^#include .*?$",
            "",
            get(repo, "net/tools/naive/" + name),
            flags=re.MULTILINE,
        )

    def lines(src, start, end):
        return "\n".join(src.splitlines()[start - 1 : end]) + "\n"

    def function(src, start):
        i = src.index(start)
        return src[i : src.index("\n}", i) + 2] + "\n"

    ua = get(repo, "components/embedder_support/user_agent_utils.cc")
    rng = get(repo, "base/rand_util.cc")
    getter = naive("preamble_getter.cc")
    socket = naive("naive_padding_socket.cc")
    connection = naive("naive_connection.cc")
    pieces = [
        naive("naive_protocol.h"),
        naive("naive_protocol.cc"),
        naive("naive_padding_framer.h"),
        naive("naive_padding_framer.cc"),
        naive("padding_utils.cc"),
        "namespace base {",
        function(rng, "uint64_t RandGenerator(uint64_t range)"),
        function(rng, "int RandIntInclusive(int min, int max)"),
        "}",
        "namespace blink {",
        lines(ua, 62, 88),
        "}",
        lines(ua, 278, 320),
        lines(ua, 567, 615),
        lines(ua, 541, 563),
        lines(ua, 954, 965),
        "namespace net {",
        '#include "naive_adapters.h"',
        lines(naive("naive_proxy_delegate.cc"), 25, 78),
        lines(naive("naive_proxy_delegate.cc"), 118, 191),
        function(
            get(repo, "net/http/proxy_client_socket.cc"),
            "void ProxyClientSocket::BuildTunnelRequest(",
        ),
        lines(socket, 19, 20),
        function(socket, "int NaivePaddingSocket::Read("),
        function(socket, "int NaivePaddingSocket::ReadNoPadding("),
        function(socket, "int NaivePaddingSocket::ReadPaddingV1("),
        function(socket, "int NaivePaddingSocket::ReadPaddingV1Payload("),
        function(socket, "int NaivePaddingSocket::Write("),
        function(socket, "int NaivePaddingSocket::WriteNoPadding("),
        function(socket, "int NaivePaddingSocket::WritePaddingV1("),
        function(socket, "int NaivePaddingSocket::WritePaddingV1Drain("),
        "namespace relay {",
        lines(get(repo, "net/spdy/spdy_session.h"), 88, 89),
        '#include "relay_adapters.h"',
        function(connection, "void NaiveConnection::Push("),
        function(connection, "void NaiveConnection::OnPushComplete("),
        "}",
        lines(getter, 141, 211),
        lines(getter, 314, 438),
        "}",
    ]
    (dest / "methods_naive.h").write_text("\n".join(pieces))
    data = ROOT / "internal/net/tools/naive/testdata"
    flags = [
        os.environ.get("CXX", "c++"),
        "-std=c++20",
        "-DNDEBUG",
        "-O1",
        "-ffunction-sections",
        "-fdata-sections",
        "-I" + str(dest),
        "-I" + str(data),
        "-I" + str(out / "http-ref"),
        "-I" + str(ROOT / "internal/net/http/testdata"),
        "-I" + str(quiche),
        "-I" + str(quiche / "quiche/common/platform/default"),
        "-I" + str(quiche / "include"),
    ]

    def obj(src):
        path = dest / (src.parent.name + "_" + src.name + ".o")
        if not path.exists() or src.stat().st_mtime > path.stat().st_mtime:
            run(*flags, "-c", src, "-o", path)
        return path

    # The HTTP/2 and HTTP/3 peer builder also builds QUICHE's absl formatting objects for H3.
    objects = [obj(quiche / "quiche/common/structured_headers.cc")]
    objects += list(quiche.glob("*_absl_*.cc.o"))
    objects += list(quiche.glob("*_hpack_hpack_constants.cc.o"))
    proxy = naive("naive_proxy.cc")
    schedule = [
        function(getter, "int PreambleGetter::DoReadComplete("),
        function(getter, "void PreambleGetter::StartOne("),
        function(proxy, "int NaiveProxy::DoAcceptComplete("),
        function(proxy, "int NaiveProxy::DoPreambleComplete("),
        function(proxy, "void NaiveProxy::CleanUpIdleConnections("),
    ]
    (dest / "methods_schedule.h").write_text("\n".join(schedule))
    url = out / "url-ref"
    schedule_obj = dest / "schedule.o"
    run(
        *flags[:6],
        "-I" + str(dest),
        "-I" + str(url),
        "-include",
        ROOT / "internal/net/base/testdata/base.h",
        "-c",
        data / "naive_schedule.cc",
        "-o",
        schedule_obj,
    )
    objects += [schedule_obj, *url.glob("*.cc.o")]
    run(
        *flags,
        data / "naive_reference.cc",
        *objects,
        "-Wl,--gc-sections",
        "-pthread",
        "-o",
        dest / "reference",
    )
