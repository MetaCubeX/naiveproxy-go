"""Build QUICHE code, including containers and compression, as test-only peers."""

import os
import re
import subprocess

from tools import ROOT
from tools.upstream import ABSEIL, BORINGSSL, QUICHE, extract
from tools.upstream import source as get

from . import compile_many

BASE = ROOT / "internal/quiche"


# No Chromium process logging. All protocol and feature defaults, including
# flags selecting HPACK's bit buffer and QPACK's overhead accounting, are
# supplied by the original QUICHE implementation.
def platform_headers(dest):
    macros = """
#pragma once
#include <iostream>
#include <cstdlib>
#include <limits>
#define QUICHE_CHECK_IMPL(x) if(!(x)) std::abort(); else if(false) std::cerr
#define QUICHE_CHECK_OK_IMPL(x) QUICHE_CHECK_IMPL((x).ok())
#define QUICHE_DCHECK_IMPL(x) if(false) std::cerr
"""
    for kind in (
        "LOG",
        "DLOG",
        "PLOG",
        "VLOG",
        "DVLOG",
        "LOG_FIRST_N",
        "LOG_EVERY_N_SEC",
        "DLOG_IF",
        "LOG_IF",
        "DVLOG_IF",
        "VLOG_IF",
        "NOTREACHED",
    ):
        macros += f"#define QUICHE_{kind}_IMPL(...) if(false) std::cerr\n"
    for level in ("DLOG_INFO", "LOG_INFO", "LOG_WARNING", "LOG_ERROR"):
        macros += f"#define QUICHE_{level}_IS_ON_IMPL() 0\n"
    for cond, op in [
        ("EQ", "=="),
        ("NE", "!="),
        ("LE", "<="),
        ("LT", "<"),
        ("GE", ">="),
        ("GT", ">"),
    ]:
        for kind in ["CHECK", "DCHECK"]:
            macros += f"#define QUICHE_{kind}_{cond}_IMPL(x,y) QUICHE_{kind}_IMPL((x){op}(y))\n"
    impl = dest / "quiche_platform_impl"
    impl.mkdir(exist_ok=True)
    (impl / "quiche_logging_impl.h").write_text(macros)


def hpack_sources(dest):
    files = list((dest / "quiche/http2/hpack").rglob("*.cc"))
    files += [
        dest / ("quiche/" + unit + ".cc")
        for unit in (
            "http2/decoder/decode_buffer",
            "http2/decoder/decode_status",
            "common/http/http_header_block",
            "common/http/http_header_storage",
            "common/quiche_simple_arena",
            "common/platform/default/quiche_platform_impl/quiche_flags_impl",
        )
    ]
    files += [
        dest / ("absl/" + unit + ".cc")
        for unit in (
            "hash/internal/hash",
            "hash/internal/city",
            "container/internal/raw_hash_set",
            "container/internal/hashtablez_sampler",
            "base/internal/raw_logging",
            "base/throw_delegate",
            "base/log_severity",
            "strings/str_cat",
            "strings/numbers",
            "strings/ascii",
            "strings/internal/ostringstream",
            "strings/internal/memutil",
            "strings/match",
            "strings/str_split",
            "numeric/int128",
        )
    ]
    return files


def compile_peer(dest, files, driver, name, dependencies=()):
    flags = [
        os.environ.get("CXX", "c++"),
        "-std=c++20",
        "-DNDEBUG",
        "-O1",
        "-ffunction-sections",
        "-fdata-sections",
        "-I.",
        "-Iquiche/common/platform/default",
        "-Iinclude",
        "-I" + str(BASE.parent),
    ]

    def compile_one(source):
        obj = dest / (str(source).replace("/", "_")[-130:] + ".o")
        changed = source.stat().st_mtime
        if source == driver:
            changed = max(
                changed,
                (BASE / "testdata/protocol.h").stat().st_mtime,
                *(dep.stat().st_mtime for dep in dependencies),
            )
        if not obj.exists() or obj.stat().st_mtime < changed:
            subprocess.run([*flags, "-c", source, "-o", obj], cwd=dest, check=True)
        return obj

    objects = compile_many(compile_one, [*files, driver])
    subprocess.run(
        [*flags, *objects, "-Wl,--gc-sections", "-pthread", "-o", dest / name],
        cwd=dest,
        check=True,
    )
    print("Built", name, "with", len(objects), "objects")


def decoder_sources(dest):
    base = dest / "quiche/http2"
    return sorted(set(hpack_sources(dest)) | set((base / "decoder").rglob("*.cc")))


def framer_sources(dest):
    base = dest / "quiche/http2/core"
    return (
        decoder_sources(dest)
        + [dest / "absl/strings/internal/stringify_sink.cc"]
        + [
            base / (name + ".cc")
            for name in (
                "http2_frame_decoder_adapter",
                "http2_structures",
                "http2_constants",
                "spdy_frame_builder",
                "spdy_no_op_visitor",
                "spdy_protocol",
                "spdy_alt_svc_wire_format",
                "spdy_framer",
            )
        ]
    )


def qpack_sources(dest):
    qcore = dest / "quiche/quic/core"
    return (
        hpack_sources(dest)
        + [qcore / "http/quic_header_list.cc"]
        + [
            p
            for p in (qcore / "qpack").glob("*.cc")
            if p.stem not in {"qpack_send_stream", "qpack_receive_stream"}
        ]
    )


def http3_sources(dest):
    absl = dest / "absl/strings"
    formatting = [
        p
        for p in (absl / "internal/str_format").glob("*.cc")
        if not any(tag in p.stem for tag in ("test", "benchmark", "mock"))
    ]
    formatting += [
        absl / (p + ".cc")
        for p in (
            "escaping",
            "charconv",
            "internal/charconv_bigint",
            "internal/charconv_parse",
            "internal/escaping",
        )
    ]
    return (
        framer_sources(dest)
        + formatting
        + [
            dest / ("quiche/" + unit + ".cc")
            for unit in (
                "quic/core/quic_constants",
                "quic/core/http/quic_header_list",
                "quic/core/http/spdy_utils",
                "quic/core/http/quic_spdy_stream_body_manager",
                "http2/adapter/header_validator",
                "common/structured_headers",
                "quic/core/quic_stream_priority",
                "quic/core/http/http_decoder",
                "quic/core/http/http_encoder",
                "quic/core/quic_data_reader",
                "quic/core/quic_data_writer",
                "common/quiche_data_reader",
                "common/quiche_data_writer",
            )
        ]
    )


def chromium_source(root, dest):
    # Compile the original Chromium net/spdy classes. The driver supplies
    # adapters for Chromium's include graph, logging, time and feature flags.
    def read(path):
        src = get(root, path)
        return re.sub(r"^#include .*$", "", src, flags=re.MULTILINE)

    def function(src, start):
        i = src.index(start)
        return src[i : src.index("\n}", i) + 2]

    def part(name):
        return read("net/spdy/" + name)

    features = read("net/base/features.cc")
    for name in ("kAlpsParsing", "kAlpsClientHintParsing"):
        if f"BASE_FEATURE({name}, base::FEATURE_ENABLED_BY_DEFAULT)" not in features:
            raise ValueError("Unexpected ALPS default for " + name)
    util = read("net/http/http_util.cc")
    ascii_upper = function(
        read("base/strings/string_util.h"), "constexpr bool IsAsciiUpper(Char c)"
    )
    coalescer = part("header_coalescer.cc")
    logging = function(coalescer, "void NetLogInvalidHeader(")
    coalescer = coalescer.replace(logging, logging[: logging.index("{")] + "{}")
    header = (
        "\n".join(
            [
                "namespace base { template <typename Char>",
                ascii_upper,
                "}",
                "namespace net {",
                function(util, "bool HttpUtil::IsTokenChar("),
                function(util, "bool HttpUtil::IsToken("),
                function(util, "bool HttpUtil::IsValidHeaderName("),
                "}",
                part("header_coalescer.h"),
                coalescer,
                part("http2_priority_dependencies.h"),
                part("http2_priority_dependencies.cc"),
                part("alps_decoder.h"),
                part("alps_decoder.cc"),
                part("buffered_spdy_framer.h"),
                part("buffered_spdy_framer.cc"),
            ]
        )
        + "\n"
    )
    path = dest / "net_spdy.h"
    if not path.exists() or path.read_text() != header:
        path.write_text(header)
    # The proxy uses Chromium's libc++ std::vector, which destroys the
    # moved-out buffers at the end of Dequeue from back to front. The host
    # reference build may use libstdc++, whose order differs.
    libcxx = read("third_party/libc++/src/include/__vector/vector.h")
    if "std::__to_address(--__soon_to_be_end)" not in libcxx:
        raise ValueError("Unexpected vector destruction order")
    queue = part("spdy_read_queue.cc")
    queue = queue.replace(
        "std::vector<std::unique_ptr<SpdyBuffer>> to_discard;",
        "LibcppVector<std::unique_ptr<SpdyBuffer>> to_discard;",
    )
    buffer = part("spdy_buffer.cc")
    # The driver consumes serialized bytes directly instead of constructing
    # an IOBuffer view for the socket writer.
    buffer = (
        buffer[: buffer.index("class SpdyBuffer::SharedFrameIOBuffer")]
        + buffer[buffer.index("SpdyBuffer::SpdyBuffer(") :]
    )
    buffer = buffer.replace(
        function(
            buffer, "scoped_refptr<IOBuffer> SpdyBuffer::GetIOBufferForRemainingData("
        ),
        "",
    )
    queues = "\n".join(
        [
            part("spdy_buffer.h"),
            buffer,
            part("spdy_read_queue.h"),
            queue,
            part("spdy_buffer_producer.h"),
            part("spdy_buffer_producer.cc"),
            part("spdy_write_queue.h"),
        ]
    ).replace("base::span<", "base::FlowSpan<")
    stream = part("spdy_stream.cc")
    session = part("spdy_session.cc")
    flow = "\n".join(
        [
            part("spdy_write_queue.cc"),
            "namespace net {",
            *[
                function(session, start)
                for start in (
                    "std::unique_ptr<SpdyBuffer> SpdySession::CreateDataBuffer(",
                    "void SpdySession::EnqueueStreamWrite(",
                    "void SpdySession::EnqueueWrite(",
                    "void SpdySession::OnWriteBufferConsumed(",
                    "void SpdySession::IncreaseSendWindowSize(",
                    "void SpdySession::DecreaseSendWindowSize(",
                    "void SpdySession::UpdateStreamsSendWindowSize(",
                    "void SpdySession::QueueSendStalledStream(",
                    "void SpdySession::ResumeSendStalledStreams(",
                    "spdy::SpdyStreamId SpdySession::PopStreamToPossiblyResume(",
                )
            ],
            *[
                function(stream, start)
                for start in (
                    "bool SpdyStream::AdjustSendWindowSize(",
                    "void SpdyStream::IncreaseSendWindowSize(",
                    "void SpdyStream::DecreaseSendWindowSize(",
                    "void SpdyStream::OnWriteBufferConsumed(",
                    "SpdyStream::ShouldRequeueStream SpdyStream::PossiblyResumeIfSendStalled(",
                    "bool SpdyStream::IsClosed(",
                    "bool SpdyStream::IsLocallyClosed(",
                    "void SpdyStream::SendData(",
                    "void SpdyStream::QueueNextDataFrame(",
                    "void SpdyStream::OnFrameWriteComplete(",
                    "int SpdyStream::OnHeadersSent(",
                    "int SpdyStream::OnDataSent(",
                )
            ],
            "} // namespace net",
        ]
    )
    dependencies = [path, BASE / "http2/testdata/spdy_flow.h"]
    for name, source in [("net_spdy_queue.h", queues), ("net_spdy_flow.h", flow)]:
        target = dest / name
        if not target.exists() or target.read_text() != source:
            target.write_text(source)
        dependencies.append(target)
    return dependencies


def http3_flow_source(dest):
    # Build the upstream control-stream methods with the real HttpDecoder,
    # HttpEncoder, QuicDataWriter, serialized priority and feature defaults.
    core = dest / "quiche/quic/core"
    send = (core / "http/quic_send_control_stream.cc").read_text()
    recv = (core / "http/quic_receive_control_stream.cc").read_text()
    decl = (core / "http/quic_receive_control_stream.h").read_text()
    qpack = (core / "qpack/qpack_send_stream.cc").read_text()

    def method(src, start):
        i = src.index(start)
        return src[i : src.index("\n}", i) + 2]

    sources = {
        "control_visitor.h": decl[
            decl.index("  void OnError(") : decl.index(
                "  QuicSpdySession* spdy_session()"
            )
        ],
        "control_stream.h": "\n".join(
            [
                method(send, "void QuicSendControlStream::MaybeSendSettingsFrame("),
                method(send, "void QuicSendControlStream::WritePriorityUpdate("),
                method(send, "void QuicSendControlStream::SendGoAway("),
                method(qpack, "void QpackSendStream::WriteStreamData("),
                method(qpack, "void QpackSendStream::MaybeSendStreamType("),
                recv[
                    recv.index(
                        "void QuicReceiveControlStream::OnDataAvailable("
                    ) : recv.index("}  // namespace quic")
                ],
            ]
        ),
    }
    dependencies = [BASE / "quic/core/http/testdata/control_flow.h"]
    for name, source in sources.items():
        path = dest / name
        if not path.exists() or path.read_text() != source:
            path.write_text(source)
        dependencies.append(path)
    return dependencies


def build(root, dest):
    extract(root, QUICHE + ":quiche", dest / "quiche")
    extract(root, ABSEIL + ":absl", dest / "absl")
    extract(root, BORINGSSL + ":include", dest / "include")
    platform_headers(dest)
    headers = chromium_source(root, dest)
    compile_peer(
        dest, framer_sources(dest), BASE / "http2/testdata/chromium.cc", "spdy", headers
    )
    compile_peer(
        dest, hpack_sources(dest), BASE / "http2/hpack/testdata/codec.cc", "hpack"
    )
    compile_peer(
        dest,
        decoder_sources(dest),
        BASE / "http2/decoder/testdata/decoder.cc",
        "decoder",
    )
    compile_peer(
        dest, framer_sources(dest), BASE / "http2/testdata/framer.cc", "framer"
    )
    compile_peer(
        dest, qpack_sources(dest), BASE / "quic/core/qpack/testdata/codec.cc", "qpack"
    )
    compile_peer(
        dest,
        http3_sources(dest),
        BASE / "quic/core/http/testdata/frames.cc",
        "http3",
        http3_flow_source(dest),
    )
