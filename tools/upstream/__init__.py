"""Pinned sources used for code generation and reference tests."""

import subprocess

VERSION = "v154.0.8037.49-5"
REV = "d04efe1ea4477c2db24a7d0e2f068b3bee931e45"
BORINGSSL = "792be6d874d04243cfeb30eb9d05179966a8e607"
QUICHE = "c729ffc2cdcea7c622fde0d2d48eb031bb7a8794"
ABSEIL = "437517003a44fadab44b4cd4c0a86ba4254448dd"
BROTLI = "9d5df9159c82718afa7dff30030291b1ed812d6d"
ZLIB = "8b0d028c108ed35f2c07ac4e72422146f42c67f6"
ZSTD = "80cea52ce6bb1712a223366398f920a32683051a"
URL = "7209ad5aca0a58d11d25bfd3a8d2bd79ae85b14a"
NAIVE = "f818aee91ce6339c3e35a0da32ec8ce64301b611"

TREES = {
    "src/third_party/boringssl/src": BORINGSSL,
    "src/net/third_party/quiche/src": QUICHE,
    "src/third_party/abseil-cpp": ABSEIL,
    "src/third_party/brotli": BROTLI,
    "src/third_party/zlib": ZLIB,
    "src/third_party/zstd": ZSTD,
    "src/url": URL,
    "src/net/tools/naive": NAIVE,
}


def git(repo, *args):
    return subprocess.check_output(["git", *args], cwd=repo)


def check_revision(repo):
    """Read the exact commit from Git, independent of the current checkout."""
    if not repo.is_dir():
        raise SystemExit(f"NaiveProxy repository not found: {repo}")
    paths = [f"{REV}:{path}" for path in TREES]
    try:
        hashes = git(repo, "rev-parse", *paths).decode().splitlines()
    except subprocess.CalledProcessError:
        raise SystemExit(f"{repo} must contain NaiveProxy {VERSION} ({REV})") from None
    if hashes != list(TREES.values()):
        raise SystemExit("Upstream source trees differ from the pinned revision")
    print(f"NaiveProxy {VERSION} ({REV})", flush=True)


def source(repo, path):
    """Read a UTF-8 source file relative to the upstream src directory."""
    return git(repo, "show", f"{REV}:src/{path}").decode("utf-8")


def extract(repo, tree, dest):
    """Export only the selected Git tree into the reference build directory."""
    dest.mkdir(parents=True, exist_ok=True)
    with subprocess.Popen(
        ["git", "archive", tree], cwd=repo, stdout=subprocess.PIPE
    ) as proc:
        subprocess.run(["tar", "-xf", "-", "-C", dest], stdin=proc.stdout, check=True)
        if proc.wait():
            raise RuntimeError(f"git archive failed for {tree}")
