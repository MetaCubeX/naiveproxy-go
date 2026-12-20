"""Build a QUICHE-only differential reference for the Go transport tests.

The BoringSSL build path must point at the directory populated by
the BoringSSL peer builder. All protocol sources are from the pinned NaiveProxy tree.
"""

import os
import re
import subprocess

from tools import ROOT
from tools.upstream import ABSEIL, QUICHE, extract

from . import compile_many


def build(repo, dest, bssl):
    for path in (
        "quiche/common",
        "quiche/quic/core",
        "quiche/quic/platform",
        "quiche/web_transport",
        "quiche/http2",
    ):
        extract(repo, QUICHE + ":" + path, dest / path)
    extract(repo, ABSEIL + ":absl", dest / "absl")

    # Supply only a no-op diagnostics backend. Use original QUICHE default
    # flags, containers, IPC-independent utility classes and protocol code.
    header = dest / "quiche_platform_impl/quiche_logging_impl.h"
    header.parent.mkdir(parents=True, exist_ok=True)
    with header.open("w") as log:
        print("#pragma once\n#include <cstdlib>\n#include <iostream>", file=log)
        print(
            "struct DummyLog { template<class T> DummyLog& operator<<(const T&) {return *this;} };",
            file=log,
        )
        for level in (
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
            print(
                "#define QUICHE_" + level + "_IMPL(...) if(false) std::cerr", file=log
            )
        for level in ("DLOG_INFO", "LOG_INFO", "LOG_WARNING", "LOG_ERROR"):
            print("#define QUICHE_" + level + "_IS_ON_IMPL() 0", file=log)
        for op, symbol in [
            ("EQ", "=="),
            ("NE", "!="),
            ("LE", "<="),
            ("LT", "<"),
            ("GE", ">="),
            ("GT", ">"),
        ]:
            print(
                "#define QUICHE_CHECK_"
                + op
                + "_IMPL(x,y) QUICHE_CHECK_IMPL((x)"
                + symbol
                + "(y))",
                file=log,
            )
            print(
                "#define QUICHE_DCHECK_" + op + "_IMPL(x,y) if(false) std::cerr",
                file=log,
            )
        print(
            "#define QUICHE_CHECK_IMPL(x) if(!(x)) std::abort(); else if(false) std::cerr",
            file=log,
        )
        print("#define QUICHE_CHECK_OK_IMPL(x) QUICHE_CHECK_IMPL((x).ok())", file=log)
        print("#define QUICHE_DCHECK_IMPL(x) if(false) std::cerr", file=log)

    # ResumeConnectionState is not linked. Declare the generated accessor
    # signatures it references, with no definitions. This avoids a protoc build
    # and guarantees a link error if this reference ever depends on them.
    proto = dest / "quiche/quic/core/proto/cached_network_parameters.proto"
    with proto.with_suffix(".pb.h").open("w") as f:
        print(
            "#pragma once\n#include <cstdint>\nnamespace quic {class CachedNetworkParameters {public:",
            file=f,
        )
        for kind, name in re.findall(
            r"optional ((?:u?int)(?:32|64)) (\w+) =", proto.read_text()
        ):
            print(f"{kind}_t {name}() const;", file=f)
        print("};}", file=f)

    # The no-op visitor records completed frames and accepts every callback.
    framer = (dest / "quiche/quic/core/quic_framer.h").read_text()
    body = framer.split("class QUICHE_EXPORT QuicFramerVisitorInterface {", 1)[1].split(
        "\n};", 1
    )[0]
    methods = re.findall(
        r"virtual\s+(void|bool|std::unique_ptr<\w+>)\s+(\w+)\s*(\([^;]*?\)(?: const)?)\s*=\s*0;",
        body,
        re.DOTALL,
    )
    assert len(methods) > 30
    with (dest / "visitor.h").open("w") as f:
        print(
            "class Visitor final: public QuicFramerVisitorInterface { public: int count=0;",
            file=f,
        )
        for t, name, args in methods:
            default = {"void": "", "bool": "return true;"}.get(t, "return nullptr;")
            if name.endswith("Frame") or name == "OnAckFrameEnd":
                default = "count++; " + default
            print(t, name + args + " override {" + default + "}", file=f)
        print("};", file=f)

    flags = [
        os.environ.get("CXX", "c++"),
        "-std=c++20",
        "-fno-access-control",
        "-DNDEBUG",
        "-O1",
        "-ffunction-sections",
        "-fdata-sections",
        "-I.",
        "-Iquiche/common/platform/default",
        "-I" + str(bssl / "src/include"),
    ]
    sources = []

    def include(prefix, names):
        sources.extend(dest / (prefix + "/" + name + ".cc") for name in names.split())

    include(
        "absl",
        """
    hash/internal/hash hash/internal/city container/internal/raw_hash_set container/internal/hashtablez_sampler
    base/internal/raw_logging base/log_severity base/throw_delegate strings/internal/stringify_sink strings/str_cat strings/numbers strings/ascii
    strings/internal/ostringstream strings/internal/memutil numeric/int128 strings/escaping
    debugging/stacktrace crc/internal/crc_cord_state synchronization/mutex synchronization/internal/create_thread_identity
    synchronization/internal/futex_waiter synchronization/internal/kernel_timeout synchronization/internal/waiter_base
    synchronization/internal/per_thread_sem base/internal/low_level_alloc base/internal/spinlock base/internal/spinlock_wait
    base/internal/cycleclock base/internal/unscaledcycleclock base/internal/sysinfo base/internal/thread_identity time/clock time/duration time/time
    status/status status/internal/status_internal strings/cord strings/internal/cord_internal
    strings/internal/cord_rep_btree strings/internal/cord_rep_crc strings/internal/cordz_info strings/internal/cordz_handle
    strings/str_split strings/match strings/internal/escaping strings/internal/utf8
    """,
    )
    include(
        "quiche/common",
        """
    simple_buffer_allocator quiche_buffer_allocator quiche_mem_slice quiche_crypto_logging quiche_text_utils quiche_data_reader quiche_data_writer quiche_random quiche_ip_address quiche_ip_address_family
    quiche_socket_address platform/default/quiche_platform_impl/quiche_flags_impl
    """,
    )
    include(
        "quiche/quic/core",
        """
    quic_alarm quic_connection_id_manager quic_framer quic_error_codes quic_packets quic_data_reader quic_data_writer quic_connection_id quic_tag quic_versions quic_utils quic_types
    quic_write_blocked_list quic_control_frame_manager quic_flow_controller
    quic_packet_creator quic_coalesced_packet quic_chaos_protector quic_ack_timestamp_list
    quic_stream_sequencer_buffer quic_stream_send_buffer_inlining quic_stream_id_manager
    quic_config quic_received_packet_manager quic_bandwidth quic_connection_stats
    quic_sent_packet_manager quic_unacked_packet_map quic_transmission_info quic_sustained_bandwidth_recorder
    quic_constants quic_packet_number quic_time crypto/transport_parameters crypto/crypto_utils
    crypto/aead_base_decrypter crypto/aead_base_encrypter crypto/aes_base_decrypter crypto/aes_base_encrypter
    crypto/aes_128_gcm_decrypter crypto/aes_128_gcm_encrypter crypto/aes_256_gcm_decrypter crypto/aes_256_gcm_encrypter
    crypto/chacha_base_decrypter crypto/chacha_base_encrypter crypto/chacha20_poly1305_tls_encrypter
    crypto/chacha20_poly1305_tls_decrypter crypto/quic_crypter crypto/quic_decrypter crypto/quic_encrypter
    """,
    )
    sources.extend(sorted((dest / "absl/strings/internal/str_format").glob("*.cc")))
    sources.extend(sorted((dest / "quiche/quic/core/congestion_control").glob("*.cc")))
    sources.extend(sorted((dest / "quiche/quic/core/frames").glob("quic_*.cc")))
    sources.append(ROOT / "internal/quiche/quic/core/testdata/reference.cc")

    def compile_one(src):
        obj = dest / (src.parent.name + "_20_" + src.name + ".o")
        peer = ROOT / "internal/quiche/quic/core/testdata/peers"
        use_peer = src.name in (
            "quic_control_frame_manager.cc",
            "quic_flow_controller.cc",
            "reference.cc",
        )
        if (
            not use_peer
            and obj.is_file()
            and obj.stat().st_mtime >= src.stat().st_mtime
        ):
            return obj
        if src.name == "quic_config.cc":
            # GCC 10's libstdc++ does not yet make std::vector constexpr.
            compat = dest / "quic_config_compat.cc"
            compat.write_text(
                src.read_text().replace(
                    "static constexpr QuicTagVector no_options;",
                    "static const QuicTagVector no_options;",
                )
            )
            src = compat
        includes = ["-I" + str(peer)] if use_peer else []
        subprocess.run(
            [flags[0], *includes, *flags[1:], "-c", src, "-o", obj],
            cwd=dest,
            check=True,
        )
        return obj

    objects = compile_many(compile_one, sources, workers=5)
    subprocess.run(
        [
            *flags,
            *objects,
            bssl / "libcrypto.a",
            "-Wl,--gc-sections",
            "-pthread",
            "-o",
            dest / "reference.new",
        ],
        cwd=dest,
        check=True,
    )
    (dest / "reference.new").replace(dest / "reference")
    print(dest / "reference", len(objects), "C++ files")
