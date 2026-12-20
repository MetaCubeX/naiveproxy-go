"""Build the locked BoringSSL library and TLS test helpers in the reference directory."""

import os
import re

from tools import ROOT
from tools.upstream import source as get

from . import boringssl, run


def build_socket(repo, dest):
    """Compile the unmodified Chromium BIO and SSL operation bodies for tests."""
    build = dest / "ssl"
    if not (build / "libssl.a").exists():
        raise SystemExit("Build libssl before the socket peer")

    def source(path):
        return get(repo, "net/" + path)

    def function(code, symbol):
        body = re.search(
            r"^(?:int|bool|void) " + symbol + r"\([^;{}]*\)(?: const)? \{.*?^\}",
            code,
            re.MULTILINE | re.DOTALL,
        )
        if not body:
            raise ValueError("missing " + symbol)
        return body[0]

    units = {
        ("socket_bio_adapter", "SocketBIOAdapter"): (
            "HasPendingReadData",
            "BIORead",
            "HandleSocketReadResult",
            "OnSocketReadComplete",
            "OnSocketReadIfReadyComplete",
            "BIOWrite",
            "SocketWrite",
            "HandleSocketWriteResult",
            "OnSocketWriteComplete",
            "CallOnReadReady",
        ),
        ("ssl_client_socket_impl", "SSLClientSocketImpl"): (
            "IsConnected",
            "IsConnectedAndIdle",
            "OnReadReady",
            "OnWriteReady",
            "DoPayloadRead",
            "DoPayloadWrite",
            "DoPeek",
            "RetryAllOperations",
            "MapLastOpenSSLError",
        ),
    }
    bodies = [
        "// Copyright The Chromium Authors",
        "// Use of this source code is governed by a BSD-style license in LICENSE.",
    ]
    errors = source("ssl/openssl_ssl_util.cc")
    singleton = re.search(
        r"^class OpenSSLNetErrorLibSingleton \{.*?^\};",
        errors,
        re.MULTILINE | re.DOTALL,
    )
    if not singleton:
        raise ValueError("missing OpenSSLNetErrorLibSingleton")
    bodies.append(singleton[0])
    for name in (
        "OpenSSLNetErrorLib",
        "MapOpenSSLErrorSSL",
        "OpenSSLPutNetError",
        "MapOpenSSLErrorWithDetails",
        "MapOpenSSLError",
    ):
        bodies.append(function(errors, name))
    for (unit, cls), names in units.items():
        code = source("socket/" + unit + ".cc")
        for name in names:
            bodies.append(function(code, cls + "::" + name))
    (build / "net_error_list.h").write_text(
        source("base/net_error_list.h"), encoding="utf-8"
    )
    (build / "socket.inc").write_text("\n".join(bodies) + "\n", encoding="utf-8")
    run(
        os.environ.get("CXX", "c++"),
        "-std=c++17",
        "-O2",
        "-DOPENSSL_NO_ASM",
        "-DNDEBUG",
        "-I" + str(dest / "src/include"),
        "-I" + str(build),
        ROOT / "internal/net/ssl/testdata/socket.cc",
        build / "libssl.a",
        dest / "libcrypto.a",
        "-pthread",
        "-o",
        build / "socket",
    )


def build(repo, dest):
    build = dest / "ssl"
    flags = boringssl.flags(dest / "src")
    helpers = ROOT / "internal/boringssl/ssl/testdata"
    for name in ("primitives", "handshake", "server", "parse"):
        source = helpers / (name + ".cc")
        extra = ["-Wl,--wrap=EVP_has_aes_hardware"] if name == "handshake" else []
        if name == "server":
            brotli = dest / "brotli"
            if not (brotli / "enc_encode.c.o").exists():
                raise SystemExit("Build Brotli before the TLS server")
            extra = ["-I" + str(brotli / "src/include"), *sorted(brotli.glob("*.c.o"))]
        run(
            *flags,
            source,
            build / "libssl.a",
            dest / "libcrypto.a",
            *extra,
            "-pthread",
            "-o",
            build / name,
        )
    build_socket(repo, dest)
