"""Check the production dependency graph independently of test helpers."""

import os
import subprocess
import sys
from importlib.util import find_spec

from tools import MODULE, ROOT


def dependencies():
    # Only follow imports reachable from the client. The optional C++
    # differential test runners depend on os/exec and testing.
    fmt = (
        "{{.ImportPath}} {{if .Standard}}std{{else}}{{.Module.Path}}"
        "{{range .EmbedFiles}} {{.}}{{end}}{{end}}"
    )
    listing = subprocess.check_output(
        ["go", "list", "-mod=readonly", "-deps", "-f", fmt, "."],
        text=True,
        cwd=ROOT,
        env=dict(os.environ, CGO_ENABLED="0", GOWORK="off"),
    )
    forbidden = (
        "crypto/tls",
        "crypto/x509",
        "net/http",
        "net/url",
        "compress",
        "encoding/asn1",
        "encoding/pem",
        "os/exec",
        "runtime/cgo",
    )
    packages = 0
    embedded = set()
    for item in listing.splitlines():
        package, owner, *resources = item.split()
        if owner not in (MODULE, "std"):
            raise RuntimeError("unexpected dependency: " + package)
        if any(package == name or package.startswith(name + "/") for name in forbidden):
            raise RuntimeError(
                "unexpected protocol, codec or host dependency: " + package
            )
        if owner == MODULE:
            packages += 1
            embedded.update(package + "/" + filename for filename in resources)
    if not packages:
        raise RuntimeError("client missing from go list")
    # Check the resources reachable through the production graph. In
    # particular, no second trust bundle or executable belongs here.
    expected = {
        MODULE + "/internal/" + name
        for name in (
            "net/cert/chrome_root_store.bin",
            "net/cert/KnownInterceptionList.bin",
            "net/cert/SPKIBlockList.bin",
            "net/base/effective_tld_names.dafsa",
            "brotli/dictionary.bin",
        )
    }
    if embedded != expected:
        raise RuntimeError(
            "unexpected change to embedded resources: "
            + ", ".join(sorted(embedded ^ expected))
        )
    print(
        f"{packages} local packages, {len(embedded)} embedded resources, "
        "standard library only, CGO_ENABLED=0"
    )


def require_interop():
    missing = [
        name
        for name in ("h2", "aioquic", "pylsqpack", "cryptography")
        if find_spec(name) is None
    ]
    if missing:
        raise SystemExit(
            "Missing "
            + ", ".join(missing)
            + ". Install tools/interop/requirements.txt."
        )


def environment(args):
    env = dict(os.environ, GOWORK="off")
    if args.interop:
        require_interop()
        for variable in ("H2_TEST_PYTHON", "H3_TEST_PYTHON", "QUICHE_AIOQUIC_PYTHON"):
            env[variable] = sys.executable
    return env


def test(args, env):
    flags = ["-race"] if args.race else []
    if args.verbose:
        flags.append("-v")
    for cmd in (
        ["go", "vet", "./..."],
        ["go", "test", "-count=1", "-timeout=300s", *flags, "./..."],
    ):
        print("+", " ".join(cmd), flush=True)
        subprocess.run(cmd, cwd=ROOT, env=env, check=True)
