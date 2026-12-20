"""Build an HPACK differential test with the original QUICHE and Abseil code."""

import os
import subprocess
from pathlib import Path

from tools import ROOT
from tools.upstream import ABSEIL, QUICHE, extract

from . import compile_many


def build(repo, dest):
    for path in ("quiche/http2/hpack", "quiche/quic/core/qpack"):
        extract(repo, QUICHE + ":" + path, dest / path)
    extract(repo, ABSEIL + ":absl", dest / "absl")

    # Only platform export attributes and diagnostic logging are supplied by the
    # harness. The containers, hashing, insertion, eviction and lookup code are upstream.
    for path, body in {
        "quiche/common/platform/api/quiche_export.h": "#define QUICHE_EXPORT\n",
        "quiche/quic/platform/api/quic_logging.h": '#include "quiche/common/platform/api/quiche_logging.h"\n#define QUIC_CHECK QUICHE_CHECK\n',
        "quiche/quic/platform/api/quic_export.h": "#define QUIC_EXPORT\n",
        "quiche/common/platform/api/quiche_logging.h": """
    #pragma once
    #include <iostream>
    #include <cstdlib>
    #define QUICHE_CHECK(x) do { if (!(x)) std::abort(); } while (0)
    #define QUICHE_CHECK_LE(x,y) QUICHE_CHECK((x)<=(y))
    #define QUICHE_DCHECK(x) QUICHE_CHECK(x)
    #define QUICHE_DCHECK_EQ(x,y) QUICHE_CHECK((x)==(y))
    #define QUICHE_DCHECK_GT(x,y) QUICHE_CHECK((x)>(y))
    #define QUICHE_DVLOG(level) if(false) std::cerr
    """,
    }.items():
        header = dest / path
        header.parent.mkdir(parents=True, exist_ok=True)
        header.write_text(body)
    flags = [
        os.environ.get("CXX", "c++"),
        "-std=c++17",
        "-DNDEBUG",
        "-O1",
        "-ffunction-sections",
        "-fdata-sections",
        "-I" + str(dest),
    ]
    sources = [
        "quiche/http2/hpack/hpack_" + unit + ".cc"
        for unit in ("entry", "constants", "static_table", "header_table")
    ]
    sources += ["quiche/quic/core/qpack/qpack_static_table.cc"]
    sources += [
        "absl/" + unit + ".cc"
        for unit in (
            "hash/internal/hash",
            "hash/internal/city",
            "container/internal/raw_hash_set",
            "container/internal/hashtablez_sampler",
            "base/internal/raw_logging",
            "base/log_severity",
            "strings/str_cat",
            "strings/numbers",
            "strings/ascii",
            "strings/internal/ostringstream",
            "strings/internal/memutil",
            "numeric/int128",
        )
    ]
    sources.append(str(ROOT / "internal/quiche/http2/hpack/testdata/reference.cc"))

    def compile_one(source):
        obj = dest / (Path(source).name + ".o")
        subprocess.run([*flags, "-c", source, "-o", obj], cwd=dest, check=True)
        return obj

    objects = compile_many(compile_one, sources)
    subprocess.run(
        [
            *flags,
            *objects,
            "-Wl,--gc-sections",
            "-pthread",
            "-o",
            dest / "reference_hpack",
        ],
        check=True,
    )
