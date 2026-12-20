"""Build the original Chromium HTTP decoding filters with local test buffers."""

import os
import re

from tools import ROOT
from tools.upstream import source

from . import run


def build(repo, out):
    dest = out / "filter"
    dest.mkdir(exist_ok=True)
    files = [
        "source_stream_type.h",
        "gzip_header.h",
        "gzip_header.cc",
        "gzip_source_stream.h",
        "gzip_source_stream.cc",
        "brotli_source_stream.cc",
        "zstd_source_stream.h",
        "zstd_source_stream.cc",
    ]
    for name in files:
        raw = source(repo, "net/filter/" + name)
        raw = re.sub(r"^#include .*?$", "", raw, flags=re.MULTILINE)
        raw = raw.replace(
            "std::to_array<char>({0x78, 0x01})", "std::array<char,2>{0x78, 0x01}"
        )
        (dest / name).write_text(raw)
    objects = []
    for codec in ("brotli", "zlib", "zstd"):
        files = list((out / codec).glob("*.o"))
        if not files:
            raise ValueError("missing " + codec + " objects")
        objects.extend(files)
    run(
        os.environ.get("CXX", "c++"),
        "-std=c++17",
        "-I" + str(dest),
        "-I" + str(out / "zlib/src"),
        "-I" + str(out / "zstd/src"),
        "-I" + str(out / "brotli/src/include"),
        "-O2",
        ROOT / "internal/net/filter/testdata/reference.cc",
        *objects,
        "-o",
        dest / "reference",
    )
