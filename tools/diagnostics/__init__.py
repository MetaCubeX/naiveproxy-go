"""Build a standalone probe against the module under test."""

import os
import subprocess
from pathlib import Path

from tools import ROOT


def compile_client(tmp, source):
    env = dict(os.environ, CGO_ENABLED="0", GOWORK="off")
    dest = Path(tmp) / (source.stem + (".exe" if os.name == "nt" else ""))
    subprocess.run(
        [
            "go",
            "build",
            "-mod=readonly",
            "-trimpath",
            "-ldflags=-s -w",
            "-o",
            dest,
            source,
        ],
        cwd=ROOT,
        env=env,
        check=True,
    )
    print(source.stem, dest.stat().st_size, "bytes", flush=True)
    return str(dest)
