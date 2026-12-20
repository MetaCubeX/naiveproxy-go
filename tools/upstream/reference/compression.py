"""Build the three upstream codecs for the stream filters and TLS test server."""

import os
from pathlib import Path

from tools import ROOT
from tools.upstream import BROTLI, ZLIB, ZSTD, extract

from . import compile_many, run


def build(repo, dest):
    for name, tree in [("brotli", BROTLI), ("zlib", ZLIB), ("zstd", ZSTD + ":src/lib")]:
        out = dest / name
        extract(repo, tree, out / "src")
        build_codec(name, out)


def build_codec(name, out):
    src = out / "src"
    flags = [os.environ.get("CC", "cc"), "-O2", "-DNDEBUG", "-std=c99"]
    driver = Path(__file__).with_suffix(".c")
    libs = []
    if name == "brotli":
        driver = ROOT / "internal/brotli/testdata/reference.c"
        flags += ["-I" + str(src / "include")]
        libs.append("-lm")
        units = [
            p for d in ("common", "enc", "dec") for p in sorted((src / d).glob("*.c"))
        ]
    elif name == "zstd":
        flags += [
            "-I" + str(src),
            "-DZSTD_DISABLE_ASM",
            "-DZSTD_LEGACY_SUPPORT=0",
            "-DREF_ZSTD",
        ]
        units = [
            p
            for d in ("common", "compress", "decompress")
            for p in sorted((src / d).glob("*.c"))
        ]
    else:
        # Chromium's x64 and arm64 builds use the chunk inflater. The
        # portable 128-bit register layout keeps it usable on either host.
        flags += [
            "-I" + str(src),
            "-DINFLATE_CHUNK_GENERIC",
            "-DINFLATE_CHUNK_READ_64LE",
        ]
        units = [
            src / (base + ".c")
            for base in (
                "adler32",
                "crc32",
                "zutil",
                "deflate",
                "trees",
                "contrib/optimizations/inflate",
                "contrib/optimizations/inffast_chunk",
                "inftrees",
                "inffast",
            )
        ]

    def compile_one(path):
        obj = out / (path.parent.name + "_" + path.name + ".o")
        run(*flags, "-c", path, "-o", obj)
        return obj

    objects = compile_many(compile_one, units)
    run(*flags, driver, *objects, *libs, "-o", out / "reference")
    print(f"Built {name} with {len(objects)} objects", flush=True)
