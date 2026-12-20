"""Compare generated data, symbols, TLS states and Go behavior with the pinned sources."""

import tempfile
from pathlib import Path

from tools import check

from . import REV, check_revision, git, reference, symbols, tls_states
from .generate import generate


def add_peers(env, out):
    marker = out / ".naiveproxy-revision"
    if not marker.is_file() or marker.read_text(encoding="ascii").strip() != REV:
        raise SystemExit(f"No completed reference build for {REV} in {out}")

    peers = {
        "BORINGSSL": "reference",
        "BORINGSSL_DER": "reference_der",
        "BORINGSSL_PKI": "reference_pki",
        "BORINGSSL_TLS": "ssl",
        "BROTLI": "brotli/reference",
        "ZLIB": "zlib/reference",
        "ZSTD": "zstd/reference",
        "FILTER": "filter/reference",
        "QUICHE_TABLE": "quiche/reference_hpack",
        "QUICHE_QUIC": "quic_ref/reference",
        "CHROMIUM_URL": "url-ref/reference",
        "CHROMIUM_HTTP": "http-ref/reference",
        "CHROMIUM_HTTP_AUTH": "http-ref/auth",
        "CHROMIUM_HTTP_STREAM": "http-ref/stream",
        "NAIVE_CLIENT": "naive-ref/reference",
        "NAIVE_TLS_X509": "ssl/x509",
    }
    for name in ("hpack", "decoder", "framer", "qpack", "http3", "spdy"):
        peers["QUICHE_" + name.upper()] = "http-transport-v2/" + name
    for name, path in peers.items():
        if not (out / path).exists():
            raise SystemExit(f"Missing reference program: {out / path}")
        env[name + "_REFERENCE"] = str(out / path)
    for name in ("handshake", "parse", "primitives", "server", "socket"):
        if not (out / "ssl" / name).is_file():
            raise SystemExit(f"Missing TLS reference program: {name}")
    for name in ("WRITE_CODEC_SAMPLES", "BROTLI_WRITE_SAMPLES"):
        env.pop(name, None)


def run(args):
    repo, out = args.repo.resolve(), args.out.resolve()
    env = check.environment(args)
    check_revision(repo)
    check.dependencies()
    generate(repo)
    symbols.check(repo)
    tls_states.check(repo)
    if not args.reuse:
        reference.build(repo, out)
    add_peers(env, out)

    # The parser corpus contains non-TLS entries in addition to the client trust anchors.
    with tempfile.TemporaryDirectory(prefix="naive-pki-") as scratch:
        pem = Path(scratch) / "test-root-store.pem"
        pem.write_bytes(
            b"\n".join(
                git(repo, "show", f"{REV}:src/net/data/ssl/chrome_root_store/{name}")
                for name in ("root_store.certs", "additional.certs")
            )
        )
        env["BORINGSSL_PKI_BUNDLE"] = str(pem)
        check.test(args, env)
