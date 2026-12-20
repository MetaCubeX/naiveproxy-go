"""Measure the Go client against a local TCP endpoint and Caddy."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

from tools import ROOT

from . import compile_client


def run(args):
    if sys.platform != "linux":
        raise SystemExit("RSS samples require Linux /proc")
    env = dict(
        os.environ, CGO_ENABLED="0", GOWORK="off", NAIVE_CADDY=str(args.caddy.resolve())
    )
    if args.many:
        env["NAIVE_RELAY_MANY"] = "1"
    else:
        env.pop("NAIVE_RELAY_MANY", None)
    probe = Path(__file__).with_name("testdata") / "relay.go"
    with tempfile.TemporaryDirectory(prefix="naive-relay-") as tmp:
        env["NAIVE_RELAY_PROBES"] = compile_client(tmp, probe)
        for _ in range(args.repeat):
            subprocess.run(
                [
                    "go",
                    "test",
                    "-count=1",
                    "-v",
                    "-timeout=15m",
                    "-run",
                    "^TestCaddyForwardProxy$",
                    "./internal/integration",
                ],
                cwd=ROOT,
                env=env,
                check=True,
            )
