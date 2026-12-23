"""Regenerate committed tables in memory before checking or updating files."""

import subprocess

from tools import ROOT
from tools.upstream import REV, TREES, git


def gofmt(text: str) -> bytes:
    return subprocess.check_output(["gofmt"], input=text.encode("utf-8"))


def generate(repo, *, write=False, inputs=None):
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
    roots = {tree: root + "/" for root, tree in TREES.items()}
    roots[REV] = ""
    sources = set()
    emitted = False

    def load(tree, path):
        nonlocal emitted
        # Consecutive outputs (e.g. both compiled blocklists) share inputs.
        if emitted:
            sources.clear()
            emitted = False
        sources.add(roots[tree] + path)
        return git(repo, "show", f"{tree}:{path}")

    def emit(name, data):
        nonlocal emitted
        emitted = True
        if inputs is not None:
            script = (
                "tools/upstream/generate/" + generator.__name__.split(".")[-1] + ".py"
            )
            for source in sorted(sources):
                inputs.append((source, script, "internal/" + name, REV))
        path = ROOT / "internal" / name
        if path in files:
            raise ValueError(f"Duplicate generator for {name}")
        files[path] = data

    for generator in (
        pki,
        ntt,
        brotli,
        zlib,
        zstd,
        abseil,
        header_tables,
        huffman,
        quic,
        chromium,
    ):
        generator.generate(load, emit)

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
