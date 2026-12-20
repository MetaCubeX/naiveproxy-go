"""Test the current client against Mihomo without editing its dependency files."""

import asyncio
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from tools import MODULE, ROOT


def run(args):
    if args.timeout_test and (not args.caddy_test or args.curl_test):
        raise SystemExit("--timeout-test requires --caddy-test without --curl-test")
    if args.curl_test and not args.caddy_test:
        raise SystemExit("--curl-test needs --caddy-test")
    checkout = args.mihomo.resolve()
    env = dict(os.environ, GOWORK="off")

    with tempfile.TemporaryDirectory(prefix="mihomo-naive-") as scratch:
        test = Path(scratch)

        def go(*cmd, **kwargs):
            return subprocess.run(
                ["go", *cmd], cwd=checkout, env=env, check=True, **kwargs
            )

        # Mihomo normally pins a published version. Override just that module
        # in a private copy, keeping the checkout and its go.sum untouched.
        for name in ("go.mod", "go.sum"):
            shutil.copyfile(checkout / name, test / name)
        modfile = f"-modfile={test / 'go.mod'}"
        go("mod", "edit", modfile, f"-replace={MODULE}={ROOT}")
        flags = [modfile, "-mod=readonly"]
        if args.race:
            flags.append("-race")
        client = go(
            "list",
            "-deps",
            *flags,
            "-f",
            '{{if eq .ImportPath "' + MODULE + '"}}{{.Dir}}{{end}}',
            "./adapter/outbound",
            stdout=subprocess.PIPE,
            text=True,
        ).stdout.strip()
        if not client or not Path(client).samefile(ROOT):
            raise SystemExit("Mihomo's Naive outbound did not select this checkout")
        go(
            "test", *flags, "-count=1", "-v",
            "-run", "^TestInboundNaive_", "./listener/inbound",
        )
        if not (args.build or args.smoke or args.caddy_test):
            return

        binary = (
            args.build.resolve()
            if args.build
            else test / ("mihomo.exe" if os.name == "nt" else "mihomo")
        )
        binary.parent.mkdir(parents=True, exist_ok=True)
        go("build", *flags, "-trimpath", "-ldflags=-s -w", "-o", binary, ".")
        if args.smoke:
            from . import smoke

            with tempfile.TemporaryDirectory(prefix="mihomo-smoke-") as tmp:
                asyncio.run(smoke.run(binary, Path(tmp)))
        if args.caddy_test:
            from .caddy import exercise

            asyncio.run(
                exercise(
                    binary,
                    args.caddy_test.resolve(),
                    test,
                    args.curl_test.resolve() if args.curl_test else None,
                    timeouts=args.timeout_test,
                )
            )
