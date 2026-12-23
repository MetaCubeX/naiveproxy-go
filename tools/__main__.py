"""Development commands for naiveproxy-go. Run from the module root."""

import argparse
import asyncio
import subprocess
from pathlib import Path

from . import check
from .upstream import check_revision
from .upstream.generate import generate


def test_flags(parser):
    parser.add_argument("--race", action="store_true", help="run the Go race detector")
    parser.add_argument(
        "--interop", action="store_true", help="enable independent Python test peers"
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="print individual Go tests"
    )


def main():
    parser = argparse.ArgumentParser(prog="python -m tools", description=__doc__)
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    test = commands.add_parser(
        "check", help="check production dependencies, vet and test"
    )
    test_flags(test)

    gen = commands.add_parser(
        "generate", help="check or update the committed resources"
    )
    gen.add_argument("repo", type=Path, help="local NaiveProxy Git repository")
    gen.add_argument(
        "--write", action="store_true", help="update files, default is check only"
    )

    verify = commands.add_parser(
        "verify", help="compare the client against pinned upstream sources"
    )
    verify.add_argument("repo", type=Path, help="local NaiveProxy Git repository")
    verify.add_argument(
        "out", type=Path, help="new build directory outside this module"
    )
    verify.add_argument(
        "--reuse", action="store_true", help="reuse the reference programs in OUT"
    )
    test_flags(verify)

    review = commands.add_parser(
        "review",
        help="index client functions and locate changes in a new upstream revision",
    )
    review.add_argument("repo", type=Path, help="local NaiveProxy Git repository")
    review.add_argument(
        "--out", required=True, type=Path, help="output directory for CSV reports"
    )
    review.add_argument("--baseline", type=Path, help="previous review directory")
    revision = review.add_mutually_exclusive_group()
    revision.add_argument(
        "--to", metavar="REV", help="compare the pinned sources to this revision"
    )
    revision.add_argument(
        "--rebase",
        action="store_true",
        help="after a pin update, carry untouched reviews from the previous revision",
    )
    review.add_argument(
        "--generators", action="store_true", help="verify and index generated resources"
    )

    mihomo = commands.add_parser(
        "mihomo", help="test the adapter or build and exercise Mihomo"
    )
    mihomo.add_argument(
        "mihomo", type=Path, help="Mihomo checkout with the Naive outbound"
    )
    mihomo.add_argument(
        "--build", type=Path, metavar="OUTPUT", help="save the built binary"
    )
    mihomo.add_argument(
        "--race", action="store_true", help="enable the Go race detector"
    )
    mihomo.add_argument(
        "--smoke", action="store_true", help="exercise two nodes over local HTTP"
    )
    mihomo.add_argument(
        "--caddy-test",
        type=Path,
        metavar="CADDY",
        help="test HTTPS and QUIC with Caddy",
    )
    extra = mihomo.add_mutually_exclusive_group()
    extra.add_argument(
        "--curl-test",
        type=Path,
        metavar="CURL",
        help="use HTTPS destinations with Caddy",
    )
    extra.add_argument(
        "--timeout-test",
        action="store_true",
        help="test tunnel rotation and idle expiry with Caddy",
    )

    compare = commands.add_parser(
        "compare", help="compare requests with the original Linux ARM64 client"
    )
    compare.add_argument(
        "reference", type=Path, help="path to the pinned Linux ARM64 ELF"
    )
    compare.add_argument(
        "--qemu", type=Path, required=True, help="path to qemu-aarch64-static"
    )
    selection = compare.add_mutually_exclusive_group()
    selection.add_argument(
        "--protocol", choices=["http", "http/1.1", "h2", "quic"], action="append"
    )
    selection.add_argument(
        "--observe-peek",
        action="store_true",
        help="measure HTTPS pre-read timing with HTTP/1.1",
    )
    compare.add_argument("--repeat", type=int, default=1)

    bench = commands.add_parser(
        "bench", help="measure Linux throughput and RSS using Caddy"
    )
    bench.add_argument(
        "caddy", type=Path, help="path to Caddy with klzgrad/forwardproxy"
    )
    bench.add_argument("--many", action="store_true", help="include 64 active clients")
    bench.add_argument("--repeat", type=int, default=1)

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return
    if not __debug__:
        parser.error("Python assertions are required, omit -O")
    if getattr(args, "repeat", 1) < 1:
        parser.error("--repeat must be positive")

    if args.command == "check":
        check.dependencies()
        check.test(args, check.environment(args))
    elif args.command == "generate":
        check_revision(args.repo)
        generate(args.repo.resolve(), write=args.write)
    elif args.command == "verify":
        from .upstream import verify

        verify.run(args)
    elif args.command == "review":
        from .upstream.review import run

        try:
            run(args)
        except ValueError as exc:
            parser.error(str(exc))
    elif args.command == "mihomo":
        from .mihomo import build

        build.run(args)
    elif args.command == "compare":
        check.require_interop()
        from .diagnostics import compare

        asyncio.run(compare.run(args))
    elif args.command == "bench":
        from .diagnostics import bench

        bench.run(args)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        raise SystemExit(
            f"{exc.cmd[0]} failed with exit status {exc.returncode}"
        ) from None
    except FileNotFoundError as exc:
        raise SystemExit(f"Missing file or program: {exc.filename}") from None
