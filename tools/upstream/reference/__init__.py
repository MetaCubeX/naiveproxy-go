"""Build the C and C++ test peers in dependency order outside the module."""

import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from tools import ROOT
from tools.upstream import REV


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def compile_many(compile_one, files, workers=6):
    with ThreadPoolExecutor(max_workers=min(workers, os.cpu_count() or 1)) as pool:
        return list(pool.map(compile_one, files))


def build(repo: Path, out: Path):
    from . import (
        boringssl,
        cert,
        compression,
        filter,
        hpack,
        http,
        http2_http3,
        naive,
        quic,
        tls,
        url,
    )

    if out == ROOT or ROOT in out.parents:
        raise SystemExit("Choose a reference build directory outside naiveproxy-go")
    if out.exists():
        raise SystemExit(f"{out} already exists. Use --reuse or a new directory.")
    out.mkdir(parents=True)

    boringssl.build(repo, out)
    compression.build(repo, out)
    filter.build(repo, out)
    tls.build(repo, out)
    cert.build(repo, out)

    hpack.build(repo, out / "quiche")
    http2_http3.build(repo, out / "http-transport-v2")
    quic.build(repo, out / "quic_ref", out)
    url.build(repo, out)
    http.build(repo, out)
    naive.build(repo, out, out / "http-transport-v2")
    (out / ".naiveproxy-revision").write_text(REV, encoding="ascii")
