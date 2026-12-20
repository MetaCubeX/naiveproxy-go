"""Regenerate committed tables in memory before checking or updating files."""

import subprocess

from tools import ROOT


def gofmt(text: str) -> bytes:
    return subprocess.check_output(["gofmt"], input=text.encode("utf-8"))


def generate(repo, *, write=False):
    from . import (
        abseil,
        brotli,
        chromium,
        header_tables,
        huffman,
        ntt,
        pki,
        quic,
        zlib,
        zstd,
    )

    files = {}

    def emit(name, data):
        path = ROOT / "internal" / name
        if path in files:
            raise ValueError(f"Duplicate generator for {name}")
        files[path] = data

    for generator in (
        pki, ntt, brotli, zlib, zstd, abseil, header_tables, huffman, quic, chromium
    ):
        generator.generate(repo, emit)

    changed = []
    for path, data in sorted(files.items()):
        if path.is_file() and path.read_bytes() == data:
            continue
        changed.append(str(path.relative_to(ROOT)))
        if write:
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(data)

    if changed and not write:
        raise SystemExit("Generated files out of date:\n" + "\n".join(changed))
    for name in changed:
        print("Updated", name)
    print(f"Verified {len(files)} generated files")
