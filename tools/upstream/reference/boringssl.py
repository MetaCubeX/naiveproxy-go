"""Build BoringSSL's crypto, PKI and TLS archives from the same source manifest."""

import json
import os

from tools import ROOT
from tools.upstream import BORINGSSL, extract, source

from . import compile_many, run


def flags(src):
    return [
        os.environ.get("CXX", "c++"),
        "-std=c++17",
        "-DOPENSSL_NO_ASM",
        "-DNDEBUG",
        "-I" + str(src / "include"),
        "-I" + str(src),
    ]


def check_issuer_order(repo):
    # chain.inc adapts the host's unordered_multimap insertion order to the
    # proxy build. Its libc++ walks through the last equivalent key, then
    # inserts after it. This affects ties in BoringSSL's issuer stable sort.
    config = source(repo, "build/config/c++/c++.gni")
    table = source(repo, "third_party/libc++/src/include/__hash_table")
    start = table.index("::__node_insert_multi_prepare(")
    end = table.index("::__node_insert_multi_perform(", start)
    if (
        "use_custom_libcxx = true" not in config
        or "__pn = __pn->__next_" not in table[start:end]
        or "if (__found !=" not in table[start:end]
        or "__pn->__next_ = __cp->__ptr();" not in table[end:]
    ):
        raise ValueError("Unexpected libc++ equal-key insertion order")


def build(repo, dest):
    check_issuer_order(repo)
    src = dest / "src"
    extract(repo, BORINGSSL, src)
    manifest = json.loads((src / "gen/sources.json").read_text(encoding="utf-8"))
    args = flags(src)

    def archive(name, units, out):
        def compile_one(path):
            obj = out / (path.replace("/", "_") + ".o")
            run(*args, "-c", src / path, "-o", obj)
            return obj

        objects = compile_many(compile_one, units)
        run("ar", "rcs", out / name, *objects)
        print(f"Built {name} with {len(objects)} objects", flush=True)

    (dest / "ssl").mkdir()
    archive("libcrypto.a", manifest["crypto"]["srcs"] + manifest["bcm"]["srcs"], dest)
    archive("libpki.a", manifest["pki"]["srcs"], dest)
    archive("libssl.a", manifest["ssl"]["srcs"], dest / "ssl")

    # The bytestring and DER drivers use the public headers with assertions enabled.
    include = [
        os.environ.get("CXX", "c++"),
        "-std=c++17",
        "-I" + str(src / "include"),
        "-I" + str(src),
    ]
    drivers = ROOT / "internal/boringssl"
    crypto = dest / "libcrypto.a"
    run(
        *include,
        drivers / "crypto/bytestring/testdata/reference.cc",
        crypto,
        "-pthread",
        "-o",
        dest / "reference",
    )
    run(
        *include,
        drivers / "pki/der/testdata/reference.cc",
        src / "pki/input.cc",
        src / "pki/parse_values.cc",
        src / "pki/parser.cc",
        crypto,
        "-pthread",
        "-o",
        dest / "reference_der",
    )
    run(
        *args,
        drivers / "pki/testdata/reference.cc",
        dest / "libpki.a",
        crypto,
        "-pthread",
        "-o",
        dest / "reference_pki",
    )
